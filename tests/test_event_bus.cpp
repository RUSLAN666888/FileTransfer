#include "app/event_bus.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

struct ClickEvent
{
    int x = 0;
    int y = 0;
};

struct KeyEvent
{
    char key = 0;
};

struct EmptyEvent
{
};

// Helper type with non-trivial copy constructor to verify that
// publishing does not make unnecessary copies of the event.
struct CountedEvent
{
    static int copies;
    int value = 0;

    CountedEvent() = default;
    explicit CountedEvent(int v) : value(v) {}
    CountedEvent(const CountedEvent& other) : value(other.value) { ++copies; }
    CountedEvent& operator=(const CountedEvent& other)
    {
        value = other.value;
        ++copies;
        return *this;
    }
};

int CountedEvent::copies = 0;

// ---------------------------------------------------------------------------
// Basic scenarios
// ---------------------------------------------------------------------------

TEST(EventBusTest, PublishWithoutSubscribersDoesNothing)
{
    app::EventBus bus;
    EXPECT_NO_THROW(bus.publish(ClickEvent{1, 2}));
}

TEST(EventBusTest, SingleSubscriberReceivesEvent)
{
    app::EventBus bus;

    int calls = 0;
    ClickEvent received{};

    auto sub = bus.subscribe<ClickEvent>(
        [&](const ClickEvent& e)
        {
            ++calls;
            received = e;
        });

    bus.publish(ClickEvent{10, 20});

    EXPECT_EQ(calls, 1);
    EXPECT_EQ(received.x, 10);
    EXPECT_EQ(received.y, 20);
}

TEST(EventBusTest, MultipleSubscribersAllReceiveEvent)
{
    app::EventBus bus;

    int a = 0;
    int b = 0;
    int c = 0;

    auto sa = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++a; });
    auto sb = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++b; });
    auto sc = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++c; });

    bus.publish(ClickEvent{1, 2});

    EXPECT_EQ(a, 1);
    EXPECT_EQ(b, 1);
    EXPECT_EQ(c, 1);
}

TEST(EventBusTest, SubscribersOfDifferentTypesAreIndependent)
{
    app::EventBus bus;

    int clicks = 0;
    int keys = 0;

    auto sc = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++clicks; });
    auto sk = bus.subscribe<KeyEvent>([&](const KeyEvent&) { ++keys; });

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(clicks, 1);
    EXPECT_EQ(keys, 0);

    bus.publish(KeyEvent{'a'});
    EXPECT_EQ(clicks, 1);
    EXPECT_EQ(keys, 1);
}

TEST(EventBusTest, PublishDoesNotCopyEventIntoHandlers)
{
    CountedEvent::copies = 0;

    app::EventBus bus;
    int seen = 0;

    auto sub = bus.subscribe<CountedEvent>([&](const CountedEvent& e) { seen = e.value; });

    CountedEvent event{42};
    const int copiesBeforePublish = CountedEvent::copies;

    bus.publish(event);

    EXPECT_EQ(seen, 42);
    EXPECT_EQ(CountedEvent::copies, copiesBeforePublish);
}

TEST(EventBusTest, HandlerIsCalledMultipleTimesForMultiplePublishes)
{
    app::EventBus bus;

    int calls = 0;
    auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });

    bus.publish(ClickEvent{1, 1});
    bus.publish(ClickEvent{2, 2});
    bus.publish(ClickEvent{3, 3});

    EXPECT_EQ(calls, 3);
}

// ---------------------------------------------------------------------------
// Subscription: RAII unsubscribe
// ---------------------------------------------------------------------------

TEST(EventBusTest, SubscriptionDestructorUnsubscribes)
{
    app::EventBus bus;

    int calls = 0;

    {
        auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });
        bus.publish(ClickEvent{1, 2});
        EXPECT_EQ(calls, 1);
    } // sub is destroyed here

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(calls, 1); // handler is no longer called
}

TEST(EventBusTest, SubscriptionResetUnsubscribesImmediately)
{
    app::EventBus bus;

    int calls = 0;
    auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(calls, 1);

    sub.reset();
    bus.publish(ClickEvent{3, 4});
    EXPECT_EQ(calls, 1);
}

TEST(EventBusTest, SubscriptionIsActiveReflectsState)
{
    app::EventBus bus;

    auto sub = bus.subscribe<ClickEvent>([](const ClickEvent&) {});
    EXPECT_TRUE(sub.is_active());

    sub.reset();
    EXPECT_FALSE(sub.is_active());
}

TEST(EventBusTest, DefaultConstructedSubscriptionIsInactive)
{
    app::EventBus::Subscription sub;
    EXPECT_FALSE(sub.is_active());
    EXPECT_NO_THROW(sub.reset());
}

TEST(EventBusTest, MultipleSubscriptionsAreIndependent)
{
    app::EventBus bus;

    int a = 0;
    int b = 0;

    auto subA = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++a; });
    auto subB = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++b; });

    subA.reset();

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(a, 0);
    EXPECT_EQ(b, 1);
}

// ---------------------------------------------------------------------------
// Move semantics of Subscription
// ---------------------------------------------------------------------------

TEST(EventBusTest, SubscriptionIsMovableAndTransferOwnership)
{
    app::EventBus bus;

    int calls = 0;

    app::EventBus::Subscription moved;
    {
        auto original = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });
        moved = std::move(original);
        // original is now empty; moved owns the subscription
    } // original is destroyed here, but it no longer owns anything

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(calls, 1); // subscription is still alive via `moved`

    moved.reset();
    bus.publish(ClickEvent{3, 4});
    EXPECT_EQ(calls, 1);
}

TEST(EventBusTest, MoveConstructedSubscriptionOwnsSubscription)
{
    app::EventBus bus;

    int calls = 0;
    auto original = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });
    app::EventBus::Subscription moved(std::move(original));

    EXPECT_TRUE(moved.is_active());
    EXPECT_FALSE(original.is_active());

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(calls, 1);
}

TEST(EventBusTest, MoveAssignmentResetsPreviousSubscription)
{
    app::EventBus bus;

    int a = 0;
    int b = 0;

    auto subA = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++a; });
    auto subB = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++b; });

    // Assigning subB over subA must unsubscribe A.
    subA = std::move(subB);

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(a, 0);
    EXPECT_EQ(b, 1);
}

// ---------------------------------------------------------------------------
// Unsubscribing during dispatch
// ---------------------------------------------------------------------------

TEST(EventBusTest, UnsubscribeDuringDispatchSkipsRemainingHandler)
{
    app::EventBus bus;

    int first = 0;
    int second = 0;

    app::EventBus::Subscription subFirst;
    app::EventBus::Subscription subSecond;

    subFirst = bus.subscribe<ClickEvent>(
        [&](const ClickEvent&)
        {
            ++first;
            subSecond.reset();
        });

    subSecond = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++second; });

    bus.publish(ClickEvent{1, 2});

    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 0);
}

TEST(EventBusTest, UnsubscribeSelfDuringDispatchDoesNotCrash)
{
    app::EventBus bus;

    int calls = 0;
    app::EventBus::Subscription sub;

    sub = bus.subscribe<ClickEvent>(
        [&](const ClickEvent&)
        {
            ++calls;
            sub.reset(); // unsubscribe self while being invoked
        });

    bus.publish(ClickEvent{1, 2});
    bus.publish(ClickEvent{3, 4});

    EXPECT_EQ(calls, 1);
}

TEST(EventBusTest, UnsubscribeAnotherHandlerAfterItWasCalled)
{
    app::EventBus bus;

    int first = 0;
    int second = 0;

    app::EventBus::Subscription subFirst;
    app::EventBus::Subscription subSecond;

    subFirst = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++first; });

    subSecond = bus.subscribe<ClickEvent>(
        [&](const ClickEvent&)
        {
            ++second;
            subFirst.reset();
        });

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 1);

    bus.publish(ClickEvent{3, 4});
    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 2);
}

// ---------------------------------------------------------------------------
// Lifetime safety
// ---------------------------------------------------------------------------

TEST(EventBusTest, SubscriptionOutlivingBusIsSafe)
{
    app::EventBus::Subscription sub;

    {
        app::EventBus bus;
        sub = bus.subscribe<ClickEvent>([](const ClickEvent&) {});
        EXPECT_TRUE(sub.is_active());
    } // bus is destroyed here, slots are gone

    // Subscription still exists but its slot is gone; reset must be safe.
    EXPECT_FALSE(sub.is_active());
    EXPECT_NO_THROW(sub.reset());
}

TEST(EventBusTest, BusOutlivingSubscriptionIsSafe)
{
    app::EventBus bus;

    int calls = 0;

    {
        auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });
        bus.publish(ClickEvent{1, 2});
        EXPECT_EQ(calls, 1);
    } // sub destroyed, slot marked inactive

    bus.publish(ClickEvent{3, 4});
    EXPECT_EQ(calls, 1);
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

TEST(EventBusTest, HandlersAreCalledInSubscriptionOrder)
{
    app::EventBus bus;

    std::vector<int> order;

    auto s1 = bus.subscribe<ClickEvent>([&](const ClickEvent&) { order.push_back(1); });
    auto s2 = bus.subscribe<ClickEvent>([&](const ClickEvent&) { order.push_back(2); });
    auto s3 = bus.subscribe<ClickEvent>([&](const ClickEvent&) { order.push_back(3); });

    bus.publish(ClickEvent{0, 0});

    EXPECT_EQ(order, (std::vector<int>{1, 2, 3}));
}

// ---------------------------------------------------------------------------
// Cleanup behavior
// ---------------------------------------------------------------------------

TEST(EventBusTest, InactiveSlotsAreCleanedUpOnNextSubscribe)
{
    app::EventBus bus;

    int calls = 0;

    auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });
    sub.reset();

    auto sub2 = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });

    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(calls, 1);
}

TEST(EventBusTest, InactiveSlotsAreCleanedUpAfterPublish)
{
    app::EventBus bus;

    int calls = 0;

    auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent&) { ++calls; });
    sub.reset();

    // Publish triggers cleanup at the end.
    bus.publish(ClickEvent{1, 2});
    EXPECT_EQ(calls, 0);

    // Subsequent publish must not call the inactive handler either.
    bus.publish(ClickEvent{3, 4});
    EXPECT_EQ(calls, 0);
}

// ---------------------------------------------------------------------------
// Empty event type
// ---------------------------------------------------------------------------

TEST(EventBusTest, EmptyEventCanBePublished)
{
    app::EventBus bus;

    int calls = 0;
    auto sub = bus.subscribe<EmptyEvent>([&](const EmptyEvent&) { ++calls; });

    bus.publish(EmptyEvent{});

    EXPECT_EQ(calls, 1);
}

// ---------------------------------------------------------------------------
// Handler lifetime: capturing local state
// ---------------------------------------------------------------------------

TEST(EventBusTest, HandlerCanCaptureLocalStateByReference)
{
    app::EventBus bus;

    std::string log;
    auto sub = bus.subscribe<ClickEvent>([&log](const ClickEvent& e) { log += std::to_string(e.x) + "," + std::to_string(e.y) + ";"; });

    bus.publish(ClickEvent{1, 2});
    bus.publish(ClickEvent{3, 4});

    EXPECT_EQ(log, "1,2;3,4;");
}
