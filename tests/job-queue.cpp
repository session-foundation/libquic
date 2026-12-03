#include "unit_test.hpp"
#include "utils.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#ifndef _WIN32
extern "C"
{
#include <arpa/inet.h>
}
#endif

namespace oxen::quic::test
{
    using namespace std::literals;

    TEST_CASE("JobQueue - One extra queue", "[jobqueue]")
    {
        Loop loop;
        JobQueue jq{loop};

        SECTION("Extra queue jobs go away, others do not.")
        {
            callback_waiter queued{[]() {}};
            callback_waiter good{[]() {}};
            callback_waiter bad{[]() {}};
            callback_waiter main_ok{[]() {}};

            // queue 3 jobs:
            //
            // one should run then queue a job onto the main job queue, which
            // should later execute without issue
            //
            // the next should destroy the created job queue
            //
            // the third should not execute
            loop.call([&]() {
                jq.call_soon([&]() { good.call(); });

                jq.call_soon([&]() { jq.stop(); });

                jq.call_soon([&]() { bad.call(); });

                // call_soon so it gets queued, as it is being called from inside the loop.
                loop.call_soon([&]() { main_ok.call(); });

                queued.call();
            });

            REQUIRE(queued.wait());

            REQUIRE(good.wait());
            REQUIRE_FALSE(bad.wait(10ms));
            REQUIRE(main_ok.wait());
        }

        SECTION("call exception if invoked after JobQueue stopped")
        {
            callback_waiter stopped{[]() {}};
            bool soon_failed{false};
            bool later_failed{false};

            jq.call([&]() {
                jq.stop();

                try
                {
                    jq.call_soon([]() {});
                }
                catch (const std::exception& e)
                {
                    soon_failed = true;
                }

                try
                {
                    jq.call_later(1s, []() {});
                }
                catch (const std::exception& e)
                {
                    later_failed = true;
                }

                stopped.call();
            });

            REQUIRE(stopped.wait());

            REQUIRE(soon_failed);
            REQUIRE(later_failed);
            REQUIRE_THROWS_AS(jq.call([]() {}), std::runtime_error);
            REQUIRE_THROWS_AS(jq.call_soon([]() {}), std::runtime_error);
            REQUIRE_THROWS_AS(jq.call_get([]() { return 0; }), std::runtime_error);
            REQUIRE_THROWS_AS(jq.call_later(1s, []() {}), std::runtime_error);
        }

        SECTION("call_get exception if JobQueue goes away before fulfilled")
        {
            jq.call([&]() {
                // this needs to happen after the call_get below is queued.  hopefully there
                // won't be some fruit-flavored platform where this sleep is insufficient.
                std::this_thread::sleep_for(10ms);
                jq.stop();
            });

            bool success{false};
            try
            {
                jq.call_get([&]() {});
            }
            catch (const std::future_error& e)
            {
                success = true;
            }
            catch (const std::exception& e)
            {}

            CHECK_NOFAIL(success);
        }
    }

    TEST_CASE("JobQueue - posts from another thread racing a stop", "[jobqueue]")
    {
        // A post passes the stopped check and then wakes the queue; stop() frees the waker on the
        // loop thread.  The wake has to land before the free, or it reaches freed memory, which a
        // macOS build shows as an occasional crash in event_active and a Linux one, without a
        // sanitiser, does not show at all.  The window is a few instructions wide, so a plain or
        // ASan build rarely hits it; TSan reports the unsynchronised read and free on every run.
        Loop loop;
        for (int round = 0; round < 500; round++)
        {
            auto jq = std::make_unique<JobQueue>(loop);
            std::atomic<bool> posting{true};
            std::thread poster{[&] {
                while (posting)
                {
                    try
                    {
                        jq->call_soon([] {});
                    }
                    catch (const std::runtime_error&)
                    {
                        break;  // stopped: what a post after the stop is meant to get
                    }
                }
            }};
            jq->stop();
            posting = false;
            poster.join();
        }
        SUCCEED("no post reached a freed waker");
    }

    TEST_CASE("JobQueue - stop() stops the timers before it releases dropped jobs", "[jobqueue]")
    {
        // Releasing a dropped job can wake another thread -- a dropped call_get's broken promise
        // does -- and that thread may then destroy the queue, so stop() must be done with the
        // queue, timers included, by then.  A dropped job's destructor that can still arm a timer
        // shows that stop() had yet to get to the timers.
        Loop loop;
        JobQueue jq{loop};

        std::atomic<bool> timer_armed{false};
        std::promise<void> released;
        auto guard = std::shared_ptr<int>{new int{0}, [&](int* p) {
                                              delete p;
                                              try
                                              {
                                                  jq.call_later(1h, [] {});
                                                  timer_armed = true;
                                              }
                                              catch (const std::runtime_error&)
                                              {}
                                              released.set_value();
                                          }};

        // Queued from inside a job, so that it is in the queue (not the running batch) when stop()
        // takes the queue's contents.
        jq.call_soon([&, g = std::move(guard)]() mutable {
            jq.call_soon([g = std::move(g)] {});
            jq.stop();
        });

        REQUIRE(released.get_future().wait_for(5s) == std::future_status::ready);
        CHECK_FALSE(timer_armed);
    }

    TEST_CASE("JobQueue - is_running says whether it has been stopped", "[jobqueue]")
    {
        Loop loop;
        JobQueue jq{loop};

        REQUIRE(jq.is_running());
        REQUIRE(loop.call_get([&] { return jq.is_running(); }));

        jq.stop();
        REQUIRE_FALSE(jq.is_running());
        REQUIRE_FALSE(loop.call_get([&] { return jq.is_running(); }));
        REQUIRE_THROWS_AS(jq.call_soon([] {}), std::runtime_error);

        // Stopping again is a no-op, and does not bring it back.
        jq.stop();
        REQUIRE_FALSE(jq.is_running());
    }

    namespace
    {
        // A job that hops from queue to queue (cyclically through `queues`) until it has made
        // `hops_left` hops, counting each one.
        struct bouncer
        {
            std::vector<JobQueue*> queues;
            size_t at;
            int hops_left;
            std::atomic<int>* hops;

            void operator()() const
            {
                ++*hops;
                if (hops_left > 1)
                    queues[(at + 1) % queues.size()]->call_soon(
                            bouncer{queues, (at + 1) % queues.size(), hops_left - 1, hops});
            }

            static void start(std::vector<JobQueue*> queues, int hops, std::atomic<int>& counter)
            {
                auto* first = queues.front();
                first->call_soon(bouncer{std::move(queues), 0, hops, &counter});
            }
        };

        // Bounces between two queues for ever, i.e. until a hop finds the next queue stopped.
        struct ping_pong
        {
            JobQueue* here;
            JobQueue* there;
            std::atomic<int>* hops;

            void operator()() const
            {
                ++*hops;
                try
                {
                    there->call_soon(ping_pong{there, here, hops});
                }
                catch (const std::runtime_error&)
                {}
            }
        };
    }  // namespace

    TEST_CASE("JobQueue - drain runs everything queued, including what the jobs queue", "[jobqueue][drain]")
    {
        Loop loop;
        JobQueue jq{loop};
        std::atomic<int> ran{0};

        // Parked so that the drain starts with all of this still queued.
        parked_loop park{loop, [] {}};
        for (int i = 0; i < 50; i++)
            jq.call_soon([&] {
                ++ran;
                jq.call_soon([&] {
                    ++ran;
                    jq.call_soon([&] { ++ran; });
                });
            });

        std::thread releaser{[&] {
            std::this_thread::sleep_for(20ms);
            park.release();
        }};
        jq.drain();
        releaser.join();
        REQUIRE(park.wait());

        CHECK(ran == 150);
        CHECK_FALSE(jq.is_running());
        CHECK_THROWS_AS(jq.call_soon([] {}), std::runtime_error);
        CHECK_THROWS_AS(jq.call_later(1ms, [] {}), std::runtime_error);
    }

    TEST_CASE("JobQueue - drain follows a chain between two queues on one loop", "[jobqueue][drain]")
    {
        Loop loop;
        JobQueue a{loop}, b{loop};
        std::atomic<int> hops{0};

        parked_loop park{loop, [] {}};
        for (int i = 0; i < 5; i++)
            bouncer::start({&a, &b}, 1000, hops);
        park.release();

        drain(a, b);
        REQUIRE(park.wait());

        CHECK(hops == 5000);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    TEST_CASE("JobQueue - drain follows a chain between queues on two loops", "[jobqueue][drain]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};
        std::atomic<int> hops{0};

        for (int i = 0; i < 5; i++)
            bouncer::start({&a, &b}, 1000, hops);
        for (int i = 0; i < 5; i++)
            bouncer::start({&b, &a}, 1001, hops);

        CHECK_FALSE(drain(10s, a, b));

        CHECK(hops == 5 * 1000 + 5 * 1001);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
        CHECK_THROWS_AS(b.call_soon([] {}), std::runtime_error);
    }

    TEST_CASE("JobQueue - a post racing the end of a drain either runs or throws", "[jobqueue][drain]")
    {
        // A post that is accepted must run: a job that a queue takes and the drain then drops would
        // show up as `accepted` exceeding `ran`.
        Loop loop1, loop2;
        for (int round = 0; round < 200; round++)
        {
            auto a = std::make_unique<JobQueue>(loop1);
            auto b = std::make_unique<JobQueue>(loop2);
            std::atomic<int> hops{0}, ran{0}, accepted{0};

            bouncer::start({a.get(), b.get()}, 50, hops);

            std::thread poster{[&] {
                for (int i = 0; i < 300; i++)
                {
                    try
                    {
                        (i % 2 ? *a : *b).call_soon([&] { ++ran; });
                        ++accepted;
                    }
                    catch (const std::runtime_error&)
                    {
                        break;
                    }
                    std::this_thread::yield();
                }
            }};

            // So that the drain starts while the poster is under way rather than before it is.
            while (accepted < 10)
                std::this_thread::yield();

            drain(*a, *b);
            poster.join();

            REQUIRE(ran == accepted);
            REQUIRE(hops == 50);
        }
    }

    TEST_CASE("JobQueue - timers stop when a drain starts", "[jobqueue][drain][timer]")
    {
        Loop loop;
        JobQueue jq{loop};

        std::atomic<int> later_fired{0}, repeat_fired{0}, fired_at_drain{-1}, ran_during{0};
        std::atomic<bool> later_threw{false}, add_timer_threw{false}, wakeable_threw{false};
        callback_waiter drained{[] {}};

        jq.call_later(1s, [&] { ++later_fired; });
        jq.add_timer(10ms, [&] {
            // Started from inside a timer callback of the queue itself, so that the drain's
            // timer-stopping job is the next thing to run on this queue.
            if (++repeat_fired != 3)
                return;
            fired_at_drain = repeat_fired.load();
            drain(drained, jq);
            jq.call_soon([&] {
                try
                {
                    jq.call_later(1ms, [&] { ++later_fired; });
                }
                catch (const std::runtime_error&)
                {
                    later_threw = true;
                }
                try
                {
                    jq.add_timer(1ms, [&] { ++repeat_fired; });
                }
                catch (const std::runtime_error&)
                {
                    add_timer_threw = true;
                }
                try
                {
                    (void)jq.add_wakeable([&] { ++repeat_fired; });
                }
                catch (const std::runtime_error&)
                {
                    wakeable_threw = true;
                }
                jq.call_soon([&] { ++ran_during; });
            });
        });

        REQUIRE(drained.wait());
        std::this_thread::sleep_for(100ms);

        CHECK(fired_at_drain == 3);
        CHECK(repeat_fired == 3);
        CHECK(later_fired == 0);
        CHECK(later_threw);
        CHECK(add_timer_threw);
        CHECK(wakeable_threw);
        CHECK(ran_during == 1);
    }

    TEST_CASE("JobQueue - a repeating timer does not keep a drain alive", "[jobqueue][drain][timer]")
    {
        Loop loop;
        JobQueue jq{loop};
        std::atomic<int> posted{0};

        jq.add_timer(1ms, [&] { jq.call_soon([&] { ++posted; }); });
        REQUIRE(wait_for([&] { return posted > 5; }));

        CHECK_FALSE(jq.drain(5s));
        CHECK_FALSE(jq.is_running());
    }

    TEST_CASE("JobQueue - a drain that cannot finish times out", "[jobqueue][drain]")
    {
        bool one_loop = GENERATE(false, true);
        Loop loop1, loop2;
        JobQueue a{loop1}, b{one_loop ? loop1 : loop2};
        std::atomic<int> hops{0};

        a.call_soon(ping_pong{&a, &b, &hops});

        std::optional<std::chrono::microseconds> timeout = 100ms;

        SECTION("blocking")
        {
            auto start = std::chrono::steady_clock::now();
            CHECK(drain(timeout, a, b));
            auto elapsed = std::chrono::steady_clock::now() - start;
            CHECK(elapsed >= 100ms);
            CHECK(elapsed < 600ms);
        }
        SECTION("non-blocking")
        {
            std::atomic<int> calls{0};
            std::atomic<bool> forced{false};
            callback_waiter done{[&](bool g) {
                forced = g;
                ++calls;
            }};
            auto start = std::chrono::steady_clock::now();
            drain(timeout, done, a, b);
            REQUIRE(done.wait());
            auto elapsed = std::chrono::steady_clock::now() - start;
            CHECK(forced);
            CHECK(elapsed >= 100ms);
            CHECK(elapsed < 600ms);
            std::this_thread::sleep_for(50ms);
            CHECK(calls == 1);
        }

        CHECK(hops > 0);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
        CHECK_THROWS_AS(a.call_soon([] {}), std::runtime_error);
        CHECK_THROWS_AS(b.call_soon([] {}), std::runtime_error);

        // Nothing is left to run: the hop counter is frozen.
        auto final_hops = hops.load();
        std::this_thread::sleep_for(20ms);
        CHECK(hops == final_hops);
    }

    TEST_CASE("JobQueue - an idle queue is not forced even when the time is already up", "[jobqueue][drain]")
    {
        Loop loop;

        // Started on the loop thread, the drain's own job is queued, and its queue woken, before
        // the drain's check is queued on the same loop, so the check always finds it done.
        for (int round = 0; round < 100; round++)
        {
            JobQueue jq{loop};
            std::promise<bool> result;
            loop.call([&] { drain(0us, [&](bool forced) { result.set_value(forced); }, jq); });
            auto f = result.get_future();
            REQUIRE(f.wait_for(5s) == std::future_status::ready);
            REQUIRE_FALSE(f.get());
        }

        JobQueue stopped{loop};
        stopped.stop();
        CHECK_FALSE(drain(0us, stopped));
    }

    TEST_CASE("JobQueue - a job running past the time limit is waited for", "[jobqueue][drain]")
    {
        // The long job leaves a chain behind it that never ends, so there is always work
        // outstanding when the drain looks after the job.
        Loop loop;
        JobQueue jq{loop};
        std::promise<void> started, go;
        std::atomic<bool> long_job_done{false};
        std::atomic<int> hops{0};
        jq.call_soon([&] {
            started.set_value();
            go.get_future().wait();
            jq.call_soon(ping_pong{&jq, &jq, &hops});
            long_job_done = true;
        });
        REQUIRE(started.get_future().wait_for(5s) == std::future_status::ready);

        std::atomic<bool> forced{false}, done_before_callback{false};
        callback_waiter done{[&](bool g) {
            forced = g;
            done_before_callback = long_job_done.load();
        }};
        drain(1ms, done, jq);
        REQUIRE_FALSE(done.wait(20ms));
        go.set_value();

        REQUIRE(done.wait());
        CHECK(done_before_callback);
        CHECK(forced);
        CHECK_FALSE(jq.is_running());
    }

    TEST_CASE("JobQueue - a queue an outside thread never lets empty is stopped when the time is up", "[jobqueue][drain]")
    {
        // In lockstep: each job waits until the next one has been posted, so whenever a job
        // returns there is another queued behind it, and the queue is never found drained.
        Loop loop;
        JobQueue jq{loop};
        std::atomic<int> posted{0}, started{0};
        std::atomic<bool> refused{false};
        std::thread poster{[&] {
            for (int i = 0;; i++)
            {
                try
                {
                    jq.call_soon([&, i] {
                        started = i + 1;
                        while (posted <= i + 1)
                            std::this_thread::yield();
                    });
                }
                catch (const std::runtime_error&)
                {
                    refused = true;
                    return;
                }
                posted = i + 1;
                while (started <= i && jq.is_running())
                    std::this_thread::yield();
            }
        }};

        while (started == 0)
            std::this_thread::yield();

        std::atomic<bool> forced{false};
        callback_waiter done{[&](bool g) { forced = g; }};
        drain(20ms, done, jq);
        bool finished = done.wait();
        if (!finished)
            jq.stop();
        poster.join();

        REQUIRE(finished);
        CHECK(forced);
        CHECK(refused);
        CHECK(started > 0);
        CHECK_FALSE(jq.is_running());
    }

    TEST_CASE("JobQueue - a drain started from a job on one of its queues", "[jobqueue][drain]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};
        std::atomic<int> hops{0};
        std::atomic<bool> ran_after{false};
        std::atomic<bool> callback_on_loop1{false};
        callback_waiter done{[&] { callback_on_loop1 = loop1.inside(); }};

        a.call_soon([&] {
            drain(done, a, b);
            // Still accepted: the drain finishes with what is queued, including this.
            a.call_soon([&] { ran_after = true; });
            bouncer::start({&b, &a}, 100, hops);
        });

        REQUIRE(done.wait());
        CHECK(callback_on_loop1);
        CHECK(ran_after);
        CHECK(hops == 100);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    TEST_CASE("JobQueue - two drains over the same queues both complete", "[jobqueue][drain][concurrent]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};
        std::atomic<int> hops{0}, first_calls{0}, second_calls{0};
        bouncer::start({&a, &b}, 100, hops);

        callback_waiter first{[&] { ++first_calls; }};
        callback_waiter second{[&](bool) { ++second_calls; }};
        drain(first, a, b);
        drain(5s, second, b, a);

        REQUIRE(first.wait());
        REQUIRE(second.wait());
        CHECK(first_calls == 1);
        CHECK(second_calls == 1);
        CHECK(hops == 100);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    TEST_CASE("JobQueue - a drain with a short limit cuts a longer one short", "[jobqueue][drain][concurrent]")
    {
        Loop loop;
        JobQueue a{loop};
        std::atomic<int> hops{0};
        a.call_soon(ping_pong{&a, &a, &hops});

        std::atomic<bool> first_forced{true};
        callback_waiter first{[&](bool f) { first_forced = f; }};
        drain(std::nullopt, first, a);

        CHECK(drain(20ms, a));

        REQUIRE(first.wait());
        // The first drain has no limit, so it never forces anything: it ends by finding its
        // queue stopped by the second, which counts as drained.
        CHECK_FALSE(first_forced);
        CHECK(hops > 0);
        CHECK_FALSE(a.is_running());
    }

    TEST_CASE("JobQueue - overlapping drains both complete", "[jobqueue][drain][concurrent]")
    {
        bool two_loops = GENERATE(false, true);
        Loop loop1, loop2;
        auto& other = two_loops ? loop2 : loop1;
        JobQueue a{loop1}, b{other}, c{loop1}, d{other};
        std::atomic<int> ab_hops{0}, c_hops{0}, d_hops{0};
        bouncer::start({&a, &b}, 200, ab_hops);
        bouncer::start({&c}, 50, c_hops);
        bouncer::start({&d}, 50, d_hops);

        callback_waiter abc{[] {}};
        callback_waiter abd{[] {}};
        drain(abc, a, b, c);
        drain(abd, a, b, d);

        REQUIRE(abc.wait());
        REQUIRE(abd.wait());
        CHECK(ab_hops == 200);
        CHECK(c_hops == 50);
        CHECK(d_hops == 50);
        for (auto* q : {&a, &b, &c, &d})
            CHECK_FALSE(q->is_running());
    }

    TEST_CASE("JobQueue - a blocking drain while a non-blocking one is in progress", "[jobqueue][drain][concurrent]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};
        std::atomic<int> hops{0};
        bouncer::start({&a, &b}, 500, hops);

        callback_waiter first{[] {}};
        drain(first, a, b);
        CHECK_FALSE(drain(5s, a, b));
        REQUIRE(first.wait());

        CHECK(hops == 500);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    TEST_CASE("JobQueue - drain callback runs once, on the first queue's loop, not synchronously", "[jobqueue][drain]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};
        auto loop1_thread = loop1.call_get([] { return std::this_thread::get_id(); });
        auto loop2_thread = loop2.call_get([] { return std::this_thread::get_id(); });

        std::atomic<int> calls{0}, hops{0};
        std::atomic<bool> returned{false};
        std::atomic<bool> before_return{false};
        std::thread::id cb_thread;
        callback_waiter done{[&] {
            cb_thread = std::this_thread::get_id();
            if (!returned)
                before_return = true;
            ++calls;
        }};

        bool second_first = GENERATE(false, true);
        bool from_loop = GENERATE(false, true);
        bool already_stopped = GENERATE(false, true);

        if (already_stopped)
        {
            a.stop();
            b.stop();
        }
        else
        {
            bouncer::start({&a, &b}, 100, hops);
        }

        auto start = [&] {
            if (second_first)
                drain(done, b, a);
            else
                drain(done, a, b);
            returned = true;
        };
        if (from_loop)
            (second_first ? loop2 : loop1).call_get(start);
        else
            start();

        REQUIRE(done.wait());
        std::this_thread::sleep_for(50ms);

        CHECK(calls == 1);
        CHECK(hops == (already_stopped ? 0 : 100));
        CHECK_FALSE(before_return);
        CHECK(cb_thread == (second_first ? loop2_thread : loop1_thread));
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    TEST_CASE("JobQueue - blocking drain returns on the calling thread", "[jobqueue][drain]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};
        std::atomic<int> hops{0};
        bouncer::start({&a, &b}, 100, hops);

        // A third loop's thread is not hosting either queue, so may block on them.
        Loop other;
        auto [forced, thread] = other.call_get([&] {
            bool f = drain(5s, a, b);
            return std::make_pair(f, std::this_thread::get_id());
        });
        CHECK_FALSE(forced);
        CHECK(thread == other.call_get([] { return std::this_thread::get_id(); }));
        CHECK(hops == 100);
    }

    TEST_CASE("JobQueue - blocking drain from a hosting loop thread throws", "[jobqueue][drain]")
    {
        Loop loop1, loop2;
        JobQueue a{loop1}, b{loop2};

        auto throws_logic_error = [](auto&& f) {
            try
            {
                f();
            }
            catch (const std::logic_error&)
            {
                return true;
            }
            return false;
        };

        CHECK(loop1.call_get([&] { return throws_logic_error([&] { drain(a, b); }); }));
        CHECK(loop2.call_get([&] { return throws_logic_error([&] { drain(a, b); }); }));
        CHECK(loop2.call_get([&] { return throws_logic_error([&] { drain(1s, a, b); }); }));
        CHECK(loop1.call_get([&] { return throws_logic_error([&] { a.drain(); }); }));
        CHECK(loop1.call_get([&] { return throws_logic_error([&] { a.drain(1s); }); }));

        // Nothing was started.
        CHECK(a.is_running());
        CHECK(b.is_running());
        CHECK_NOTHROW(a.call_later(1h, [] {}));

        drain(a, b);
        CHECK_FALSE(a.is_running());
    }

    TEST_CASE("JobQueue - a stopped queue counts as drained", "[jobqueue][drain]")
    {
        Loop loop;
        JobQueue a{loop}, b{loop};

        SECTION("stopped before the drain")
        {
            a.stop();
            std::atomic<int> hops{0};
            bouncer::start({&b}, 10, hops);
            CHECK_FALSE(drain(5s, a, b));
            CHECK(hops == 10);
        }
        SECTION("stopped during the drain")
        {
            // b would otherwise be idle and a never would; parked so that the drain starts first.
            std::atomic<int> hops{0};
            std::atomic<bool> forced{true};
            callback_waiter done{[&](bool g) { forced = g; }};
            {
                parked_loop park{loop, [] {}};
                a.call_soon(ping_pong{&a, &a, &hops});
                a.call_soon([&] { a.stop(); });
                drain(5s, done, a, b);
                park.release();
                REQUIRE(park.wait());
            }
            REQUIRE(done.wait());
            CHECK_FALSE(forced);
            CHECK(hops > 0);
        }
        SECTION("everything already stopped")
        {
            a.stop();
            b.stop();
            drain(a, b);
            CHECK_FALSE(drain(5s, b, a));
            callback_waiter done{[](bool) {}};
            drain(5s, done, a);
            CHECK(done.wait());
        }

        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    // The members drain only their own queue and take no other, so `a.drain(b)`, which reads as
    // draining both, must not compile in any of its shapes.
    template <typename... Args>
    concept member_drain_accepts = requires(JobQueue& q, Args&&... args) { q.drain(std::forward<Args>(args)...); };
    static_assert(member_drain_accepts<>);
    static_assert(member_drain_accepts<std::chrono::seconds>);
    static_assert(member_drain_accepts<std::function<void()>>);
    static_assert(member_drain_accepts<std::chrono::seconds, std::function<void(bool)>>);
    static_assert(!member_drain_accepts<JobQueue&>);
    static_assert(!member_drain_accepts<std::chrono::seconds, JobQueue&>);
    static_assert(!member_drain_accepts<std::function<void()>, JobQueue&>);
    static_assert(!member_drain_accepts<std::chrono::seconds, std::function<void(bool)>, JobQueue&>);

    TEST_CASE("JobQueue - drain misuse", "[jobqueue][drain]")
    {
        Loop loop;
        JobQueue a{loop}, b{loop};

        CHECK_THROWS_AS(drain(a, a), std::logic_error);
        CHECK_THROWS_AS(drain(1s, b, a, b), std::logic_error);
        CHECK_THROWS_AS(drain([] {}, a, b, a), std::logic_error);
        CHECK_THROWS_AS(drain(1s, [](bool) {}, a, a), std::logic_error);
        // The refused drains left the queues untouched: still running, timers still allowed.
        CHECK(a.is_running());
        CHECK(b.is_running());
        TimerID t;
        CHECK_NOTHROW(t = b.add_timer(1h, [] {}));
        CHECK(b.remove(t));

        drain(a, b);
        CHECK_FALSE(a.is_running());
        CHECK_FALSE(b.is_running());
    }

    TEST_CASE("JobQueue - an empty timeout never times out", "[jobqueue][drain]")
    {
        // The drain first looks from the first queue's loop while the second queue is busy on
        // another, so a drain that took an empty limit for a zero one would stop them at once and
        // report them forced.
        Loop loop1, loop2;
        auto drain_while_busy = [&](auto&& do_drain) {
            JobQueue idle{loop1}, busy{loop2};
            busy.call_soon([] { std::this_thread::sleep_for(50ms); });
            return do_drain(idle, busy);
        };
        auto drain_with_callback = [](auto timeout, JobQueue& a, JobQueue& b) {
            std::atomic<bool> forced{true};
            callback_waiter done{[&](bool g) { forced = g; }};
            drain(timeout, done, a, b);
            REQUIRE(done.wait());
            return forced.load();
        };

        std::optional<std::chrono::microseconds> no_timeout;
        CHECK_FALSE(drain_while_busy([&](JobQueue& a, JobQueue& b) { return drain(no_timeout, a, b); }));
        CHECK_FALSE(drain_while_busy([&](JobQueue& a, JobQueue& b) { return drain(std::nullopt, a, b); }));
        CHECK_FALSE(drain_while_busy([&](JobQueue& a, JobQueue& b) { return drain_with_callback(no_timeout, a, b); }));
        CHECK_FALSE(drain_while_busy([&](JobQueue& a, JobQueue& b) { return drain_with_callback(std::nullopt, a, b); }));
    }

    TEST_CASE("JobQueue - single-queue drain shorthands", "[jobqueue][drain]")
    {
        Loop loop;
        JobQueue a{loop}, b{loop}, c{loop}, d{loop}, e{loop};
        std::atomic<int> ran{0};
        for (auto* q : {&a, &b, &c, &d, &e})
            q->call_soon([&] { ++ran; });

        a.drain();
        CHECK_FALSE(b.drain(5s));
        std::optional<std::chrono::microseconds> no_timeout;
        CHECK_FALSE(e.drain(no_timeout));
        callback_waiter c_done{[] {}};
        c.drain(c_done);
        std::atomic<bool> d_forced{true};
        callback_waiter d_done{[&](bool f) { d_forced = f; }};
        d.drain(5s, d_done);
        REQUIRE(c_done.wait());
        REQUIRE(d_done.wait());

        CHECK_FALSE(d_forced);
        CHECK(ran == 5);
        for (auto* q : {&a, &b, &c, &d, &e})
            CHECK_FALSE(q->is_running());
    }

}  // namespace oxen::quic::test

// Outside oxen::quic, so that only argument-dependent lookup can find drain().
TEST_CASE("JobQueue - drain found by argument-dependent lookup", "[jobqueue][drain]")
{
    using namespace std::chrono_literals;
    oxen::quic::Loop loop;
    oxen::quic::JobQueue a{loop}, b{loop}, c{loop}, d{loop}, e{loop}, f{loop}, g{loop}, h{loop};

    drain(a, b);
    CHECK_FALSE(drain(5s, c, d));

    std::promise<void> untimed;
    std::promise<bool> timed;
    drain([&] { untimed.set_value(); }, e, f);
    drain(5s, [&](bool forced) { timed.set_value(forced); }, g, h);
    REQUIRE(untimed.get_future().wait_for(5s) == std::future_status::ready);
    auto forced = timed.get_future();
    REQUIRE(forced.wait_for(5s) == std::future_status::ready);
    CHECK_FALSE(forced.get());

    for (auto* q : {&a, &b, &c, &d, &e, &f, &g, &h})
        CHECK_FALSE(q->is_running());
}
