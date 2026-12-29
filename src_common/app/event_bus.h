#ifndef APP_EVENT_BUS_H
#define APP_EVENT_BUS_H

#include <algorithm>
#include <functional>
#include <memory>
#include <type_traits>
#include <typeindex>
#include <unordered_map>
#include <utility>
#include <vector>

namespace app
{

/**
 * @brief Type-safe publish/subscribe event bus.
 *
 * The bus dispatches events to handlers subscribed to a specific event type.
 * Subscriptions are managed through an RAII token (@ref Subscription): the
 * subscription stays active only while the returned token is alive. Destroying
 * or resetting the token unsubscribes the handler.
 *
 * @note Thread safety: this class is NOT thread-safe. Calling subscribe(),
 *       publish(), or reset() concurrently from multiple threads results in
 *       a data race. External synchronization (e.g. a mutex) is required.
 *
 * @note Event inheritance is not supported. Publishing an event of type
 *       @c Base does not invoke handlers subscribed to @c Derived, and vice
 *       versa. Each exact event type has its own subscription list keyed by
 *       @c std::type_index.
 *
 * @par Example
 * @code
 * app::EventBus bus;
 *
 * // The subscription stays active as long as `sub` is alive.
 * auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent& e) {
 *     std::cout << e.x << ", " << e.y << "\n";
 * });
 *
 * bus.publish(ClickEvent{10, 20});
 *
 * sub.reset();                 // explicit unsubscribe
 * // or let `sub` go out of scope
 * @endcode
 *
 * @warning Always store the returned @ref Subscription. If the token is
 *          discarded, the handler is unsubscribed immediately at the end of
 *          the full expression:
 * @code
 * bus.subscribe<ClickEvent>(handler);   // BUG: unsubscribed right away
 * auto sub = bus.subscribe<ClickEvent>(handler); // OK: stays active
 * @endcode
 */
class EventBus
{
  private:
    /**
     * @brief Type-erased base for all subscription slots.
     *
     * Stores only the state that is independent of the event type: the
     * @c active flag. Concrete handlers live in @ref Slot.
     */
    struct SlotBase
    {
        virtual ~SlotBase() = default;

        /// @brief Whether this subscription is still active.
        ///
        /// Set to @c false by @ref Subscription::reset() (and by the
        /// @ref Subscription destructor). Inactive slots are skipped during
        /// dispatch and removed from the list by @ref cleanup().
        bool active = true;
    };

    /**
     * @brief Concrete slot holding a typed handler for a specific event type.
     *
     * @tparam Event Event type this slot handles. Must not be a reference or
     *               const-qualified type (enforced by @ref subscribe).
     *
     * Slots of different event types are stored together in a @ref SlotList
     * via @c std::shared_ptr<SlotBase>.
     */
    template <typename Event> struct Slot final : SlotBase
    {
        /**
         * @brief Construct a slot from a handler.
         * @param handler Callable invocable with @c const Event&.
         */
        explicit Slot(std::function<void(const Event&)> handler) : handler(std::move(handler)) {}

        /**
         * @brief Invoke the stored handler with an event.
         * @param event Event to pass to the handler.
         */
        void invoke(const Event& event) { handler(event); }

        /// @brief The wrapped handler.
        std::function<void(const Event&)> handler;
    };

    /// @brief List of slots for a single event type.
    using SlotList = std::vector<std::shared_ptr<SlotBase>>;

  public:
    /**
     * @brief RAII token representing a single subscription.
     *
     * The subscription is active while the token is alive. The token holds a
     * @c std::weak_ptr to the internal slot, so it does not extend the slot's
     * lifetime. If the @ref EventBus has already been destroyed, @ref reset()
     * and @ref is_active() are safe and do nothing (the weak pointer cannot
     * be locked).
     *
     * @par Copy/move semantics
     * The token is non-copyable (ownership of a subscription is unique) but
     * movable. Moving transfers ownership; the moved-from token becomes
     * inactive.
     *
     * @par Example
     * @code
     * app::EventBus::Subscription sub;
     * {
     *     sub = bus.subscribe<ClickEvent>(handler);
     *     // active
     * }
     * // still active: owned by `sub`
     *
     * sub.reset();
     * // inactive
     * @endcode
     */
    class Subscription
    {
      public:
        /// @brief Construct an inactive token (no subscription).
        Subscription() = default;

        /**
         * @brief Construct a token for the given slot.
         * @param slot Shared pointer to the slot to track. Only a weak
         *             reference is stored.
         *
         * @note This constructor is an implementation detail and is normally
         *       called by @ref EventBus::subscribe.
         */
        explicit Subscription(const std::shared_ptr<SlotBase>& slot) : slot_(slot) {}

        /// @brief Unsubscribes if still active.
        ~Subscription() { reset(); }

        Subscription(const Subscription&) = delete;
        Subscription& operator=(const Subscription&) = delete;

        /**
         * @brief Move-construct a token, transferring ownership.
         * @param other Token to move from. Becomes inactive.
         */
        Subscription(Subscription&& other) noexcept : slot_(std::move(other.slot_)) {}

        /**
         * @brief Move-assign a token.
         *
         * Unsubscribes the previously owned subscription (if any), then takes
         * ownership of @p other's subscription.
         *
         * @param other Token to move from. Becomes inactive.
         * @return Reference to @c *this.
         */
        Subscription& operator=(Subscription&& other) noexcept
        {
            if (this != &other)
            {
                reset();
                slot_ = std::move(other.slot_);
            }

            return *this;
        }

        /**
         * @brief Unsubscribe and release the token.
         *
         * If the tracked slot still exists, marks it inactive so that it is
         * skipped during dispatch and removed by the next cleanup. Safe to
         * call multiple times and safe to call after the @ref EventBus has
         * been destroyed.
         *
         * @note This function is @c noexcept and never throws.
         */
        void reset() noexcept
        {
            if (auto slot = slot_.lock())
            {
                slot->active = false;
            }

            slot_.reset();
        }

        /**
         * @brief Check whether the subscription is still active.
         * @return @c true if the token owns an active subscription,
         *         @c false if the token is empty, was reset, or the
         *         @ref EventBus (and thus the slot) has been destroyed.
         */
        bool is_active() const noexcept
        {
            if (auto slot = slot_.lock())
            {
                return slot->active;
            }

            return false;
        }

      private:
        /// @brief Weak reference to the tracked slot.
        std::weak_ptr<SlotBase> slot_;
    };

    /// @brief Construct an empty bus.
    EventBus() = default;

    /// @brief Destroy the bus. All subscriptions become invalid.
    ~EventBus() = default;

    EventBus(const EventBus&) = delete;
    EventBus& operator=(const EventBus&) = delete;

    EventBus(EventBus&&) = delete;
    EventBus& operator=(EventBus&&) = delete;

    /**
     * @brief Subscribe a handler to events of type @p Event.
     *
     * @tparam Event Event type to subscribe to. Must not be a reference or
     *               const-qualified type.
     * @tparam Handler Callable type invocable with @c const Event&.
     *
     * @param handler Handler to invoke on every published event of type
     *                @p Event. Stored as @c std::function<void(const Event&)>.
     *
     * @return An RAII @ref Subscription token. The subscription stays active
     *         only while the returned token is alive. Store it in a variable,
     *         a class member, or a container; discarding it unsubscribes the
     *         handler immediately at the end of the full expression.
     *
     * @par Example
     * @code
     * auto sub = bus.subscribe<ClickEvent>([&](const ClickEvent& e) {
     *     handle(e);
     * });
     * @endcode
     *
     * @note Subscribing during dispatch does not affect the currently
     *       running @ref publish: the new handler is not present in the
     *       snapshot taken at the start of that publish and will only be
     *       invoked on subsequent publishes.
     */
    template <typename Event, typename Handler> Subscription subscribe(Handler&& handler)
    {
        static_assert(!std::is_reference<Event>::value, "Event type must not be a reference");

        static_assert(!std::is_const<Event>::value, "Event type must not be const");

        auto slot = std::make_shared<Slot<Event>>(std::function<void(const Event&)>(std::forward<Handler>(handler)));

        auto& slots = subscribers_[std::type_index(typeid(Event))];

        cleanup(slots);
        slots.push_back(slot);

        return Subscription(slot);
    }

    /**
     * @brief Publish an event to all active subscribers of its type.
     *
     * Copies the subscriber list before dispatch so that handlers may
     * subscribe or unsubscribe without invalidating the current iteration.
     * Handlers that were deactivated before their turn (e.g. unsubscribed by
     * an earlier handler during the same publish) are skipped.
     *
     * @tparam Event Event type. Must match the type used in @ref subscribe
     *               exactly (inheritance is not supported).
     * @param event Event to dispatch. Passed to handlers by const reference;
     *              no copies are made by the bus.
     *
     * @par Example
     * @code
     * bus.publish(ClickEvent{10, 20});
     * @endcode
     *
     * @note If no handlers are subscribed to @p Event, this function does
     *       nothing.
     *
     * @note Handlers are invoked in subscription order. However, cleanup of
     *       inactive slots may reorder remaining slots, so the order is only
     *       guaranteed relative to the current active set.
     */
    template <typename Event> void publish(const Event& event)
    {
        const auto it = subscribers_.find(std::type_index(typeid(Event)));

        if (it == subscribers_.end())
        {
            return;
        }

        // Copy the list so subscription changes during dispatch
        // do not invalidate the current iteration.
        const SlotList snapshot = it->second;

        for (const auto& base_slot : snapshot)
        {
            if (!base_slot->active)
            {
                continue;
            }

            auto slot = std::static_pointer_cast<Slot<Event>>(base_slot);
            slot->invoke(event);
        }

        // Reacquire the list because callbacks may have subscribed
        // to additional handlers and caused a rehash.
        const auto current_it = subscribers_.find(std::type_index(typeid(Event)));

        if (current_it != subscribers_.end())
        {
            cleanup(current_it->second);
        }
    }

  private:
    /**
     * @brief Remove inactive slots from a list.
     *
     * Uses the erase-remove idiom. Called lazily on @ref subscribe and at the
     * end of @ref publish, so unsubscribed slots may remain in the list until
     * one of those operations runs.
     *
     * @param slots Slot list to clean up.
     */
    static void cleanup(SlotList& slots)
    {
        slots.erase(std::remove_if(slots.begin(), slots.end(), [](const std::shared_ptr<SlotBase>& slot) { return !slot->active; }), slots.end());
    }

    /// @brief Map from event type to the list of its subscriber slots.
    std::unordered_map<std::type_index, SlotList> subscribers_;
};

} // namespace app

#endif
