/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */
#define PVXS_ENABLE_EXPERT_API

#include <atomic>
#include <cstring>
#include <typeinfo>

#include <testMain.h>

#include <epicsUnitTest.h>

#include <epicsEvent.h>

#include <pvxs/unittest.h>
#include <pvxs/log.h>
#include <pvxs/client.h>
#include <pvxs/server.h>
#include <pvxs/sharedpv.h>
#include <pvxs/source.h>
#include <pvxs/nt.h>

namespace {
using namespace pvxs;

struct BasicTest {
    Value initial;
    server::SharedPV mbox;
    server::Server serv;
    client::Context cli;

    epicsEvent evt;
    std::shared_ptr<client::Subscription> sub;

    BasicTest()
        :initial(nt::NTScalar{TypeCode::Int32}.create())
        ,mbox(server::SharedPV::buildReadonly())
        ,serv(server::Config::isolated()
              .build()
              .addPV("mailbox", mbox))
        ,cli(serv.clientConfig().build())
    {
        testShow()<<"Server:\n"<<serv.config()
                  <<"Client:\n"<<cli.config();

        initial["value"] = 42;
    }

    ~BasicTest()
    {
        if(cli.use_count()>1u)
            testAbort("Tester Context leak");
    }

    void subscribe(const char *name)
    {
        sub = cli.monitor(name)
                .maskConnected(false)
                .maskDisconnected(false)
                .event([this](client::Subscription& sub) {
                    testDiag("Event evt");
                    evt.signal();
                })
                .exec();
    }

    void post(int32_t v)
    {
        auto update(initial.cloneEmpty());
        update["value"] = v;
        mbox.post(update);
    }

    static
    Value pop(const std::shared_ptr<client::Subscription>& sub, epicsEvent& evt)
    {
        while(true) {
            if(auto ret = sub->pop()) {
                return ret;

            } else if (!evt.wait(5.0)) {
                testAbort("timeout waiting for event");
            }
        }
    }

    void orphan()
    {
        testShow()<<__func__;

        auto op = cli.monitor("nonexistent").exec();

        // clear Context to orphan in-progress operation
        cli = client::Context();
        op.reset();
    }

    void cancel()
    {
        testShow()<<__func__;
        epicsEvent done;

        cli.monitor("nonexistent")
                .onInit([&done](client::Subscription&, const Value&)
        {
            done.signal();
        })
                .exec();

        testOk1(!done.wait(1.1));
    }

    void asyncCancel()
    {
        testShow()<<__func__;
        auto done(std::make_shared<epicsEvent>());

        cli.monitor("nonexistent")
                .syncCancel(false)
                .onInit([done](client::Subscription&, const Value&)
        {
            done->signal();
        })
                .exec();

        testOk1(!done->wait(1.1));
    }

    void badRequest()
    {
        testShow()<<__func__;

        serv.start();
        mbox.open(initial);

        auto sub(cli.monitor("mailbox")
                 .field("nonexistent")
                 .maskConnected(false)
                 .maskDisconnected(false)
                 .event([this](client::Subscription&) {
                     testDiag("Event evt");
                     evt.signal();
                 })
                 .exec());

        cli.hurryUp();

        testThrows<client::Connected>([this, &sub]() {
            testShow()<<pop(sub, evt);
        });

        testThrows<client::RemoteError>([this, &sub]() {
            testShow()<<pop(sub, evt);
        });
    }

    void testNoMark()
    {
        initial.unmark();
        mbox.open(initial);
        serv.start();
        subscribe("mailbox");

        testThrows<client::Connected>([this](){
            pop(sub, evt);
        });

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 0);
        } else {
            testFail("Missing initial data update");
        }
    }
};

struct TestLifeCycle : public BasicTest
{
    TestLifeCycle()
    {
        serv.start();
        mbox.open(initial);
        subscribe("mailbox");

        cli.hurryUp();

        testThrows<client::Connected>([this](){
            pop(sub, evt);
        });
    }

    void phase1()
    {
        testShow()<<"begin "<<__func__;

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 42);
        } else {
            testFail("Missing data update");
        }

        post(123);

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 123);
        } else {
            testFail("Missing data update 2");
        }

        testShow()<<"end "<<__func__;
    }

    void phase2(bool howdisconn)
    {
        testShow()<<"begin "<<__func__;

        if(howdisconn) {
            testDiag("Stopping server");
            serv.stop();
        } else {
            testDiag("close() mbox");
            mbox.close();
        }

        testThrows<client::Disconnect>([this](){
            pop(sub, evt);
            sub->pop();
        });

        testShow()<<"end "<<__func__;
    }

    void testBasic(bool howdisconn)
    {
        testShow()<<__func__<<" "<<howdisconn;
        phase1();
        phase2(howdisconn);
        testFalse(sub->pop())<<"No events after Disconnect";
    }

    void testSecond()
    {
        testShow()<<__func__;

        epicsEvent evt2;

        auto mbox2(server::SharedPV::buildReadonly());
        mbox2.open(initial);
        serv.addPV("mailbox2", mbox2);

        auto sub2 = cli.monitor("mailbox2")
                        .maskConnected(true)
                        .maskDisconnected(false)
                        .event([&evt2](client::Subscription& sub) {
                            testDiag("Event evt2");
                            evt2.signal();
                        })
                        .exec();

        phase1();

        if(auto val = pop(sub2, evt2)) {
            testEq(val["value"].as<int32_t>(), 42);
        } else {
            testFail("Missing data update");
        }

        phase2(false);

        // closing mbox should not disconnect mbox2.

        auto update(initial.cloneEmpty());
        update["value"] = 39;
        mbox2.post(update);

        if(auto val = pop(sub2, evt2)) {
            testEq(val["value"].as<int32_t>(), 39);
        } else {
            testFail("Missing data update");
        }
    }

    void testDelta()
    {
        testShow()<<__func__;

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 42);
            testEq(val["alarm.severity"].as<uint32_t>(), 0u);
            testTrue(val["value"].isMarked(false));
            testFalse(val["alarm.severity"].isMarked(false));
        } else {
            testFail("Missing data update");
        }

        // leave .value at 42
        {
            auto update(initial.cloneEmpty());
            update["alarm.severity"] = 1;
            mbox.post(update);
        }

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 42);
            testEq(val["alarm.severity"].as<uint32_t>(), 1u);
            testFalse(val["value"].isMarked(false));
            testTrue(val["alarm.severity"].isMarked(false));
        } else {
            testFail("Missing data update");
        }
    }
};

struct TestReconn : public BasicTest
{
    void testReconn(bool closechan)
    {
        testShow()<<__func__;

        serv.start();
        mbox.open(initial);
        subscribe("mailbox");

        cli.hurryUp();

        testThrows<client::Connected>([this](){
            auto val(pop(sub, evt));
            testTrue(false)<<" unexpected\n"<<val.format();
        });

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 42)<<"Initial data update";
        } else {
            testFail("Missing data update");
        }

        if(closechan) {
            testDiag("Close channel");
            mbox.close();

        } else {
            testDiag("Stop server");
            serv.stop();
        }

        testThrows<client::Disconnect>([this](){
            pop(sub, evt);
        })<<"Expecting Disconnect after stopping server";

        testFalse(sub->pop())<<"No events after Disconnect";
        errlogFlush();

        initial["value"] = 15;

        if(closechan) {
            testDiag("reopen channel");
            mbox.open(initial);

        } else {
            testDiag("Starting server");
            mbox.post(initial);
            serv.start();
        }

        testThrows<client::Connected>([this](){
            auto x = pop(sub, evt);
            testTrue(false)<<"Unexpected event : "<<x;
        })<<"Expecting Connected after restarting server";
        errlogFlush();

        if(auto val = pop(sub, evt)) {
            testEq(val["value"].as<int32_t>(), 15);
        } else {
            testFail("Missing data update");
        }
    }
};

// Posts more updates than the queue holds before the subscription starts, then reads the statistics
struct SquashSource final : server::Source {
    const Value prototype{nt::NTScalar{TypeCode::Int32}.create()};
    server::MonitorStat stats;
    epicsEvent done;

    void onSearch(Search& op) override {
        for(auto& pv : op) {
            if(strcmp(pv.name(), "squash")==0)
                pv.claim();
        }
    }

    void onCreate(std::unique_ptr<server::ChannelControl>&& op) override {
        op->onSubscribe([this](std::unique_ptr<server::MonitorSetupOp>&& setup) {
            auto ctrl(setup->connect(prototype));
            for(int32_t i=0; i<10; i++)
                ctrl->post(prototype.cloneEmpty().update("value", i));
            ctrl->stats(stats);
            done.signal();
        });
    }
};

void testSquashStats()
{
    testShow()<<__func__;

    auto src(std::make_shared<SquashSource>());
    auto serv(server::Config::isolated().build().addSource("squash", src).start());
    auto cli(serv.clientConfig().build());

    auto sub(cli.monitor("squash").record("queueSize", 4).exec());
    testTrue(src->done.wait(5.0))<<"subscription set up";

    testEq(src->stats.limitQueue, 4u);
    testEq(src->stats.nQueue, 4u)<<"queue length";
    testEq(src->stats.nSquash, 6u)<<"updates squashed into the last queued";
}

} // namespace

MAIN(testmon)
{
    testPlan(47);
    testSetup();
    try{
        logger_config_env();
        BasicTest().orphan();
        BasicTest().cancel();
        BasicTest().asyncCancel();
        BasicTest().badRequest();
        BasicTest().testNoMark();
        TestLifeCycle().testBasic(true);
        TestLifeCycle().testBasic(false);
        TestLifeCycle().testSecond();
        TestLifeCycle().testDelta();
        TestReconn().testReconn(false);
        TestReconn().testReconn(true);
        testSquashStats();
    }catch(std::exception& e) {
        testFail("Unhandled exception %s : %s", typeid(e).name(), e.what());
        throw;
    }
    cleanup_for_valgrind();
    return testDone();
}
