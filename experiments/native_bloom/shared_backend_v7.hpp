#pragma once
#include <bloom/lrs.h>
#include <coroutine>
#include <exception>
#include <stdexcept>
#include <utility>

namespace bloom::shared_v7 {
enum class Round { fold, terminal };
struct Event { Round round; Seed digest; };
struct Feed {
    std::vector<uint16_t> phi;
    std::vector<uint16_t> terminal_table;
    Poly selected{};
    Seed round_seed{}, common{};
};

// Each lane suspends with its binding Fiat-Shamir digest. Only the enclosing
// transaction can advance the shared fold or supply the terminal challenge.
template<class T> class Lane {
public:
    struct promise_type {
        T result{};
        Event event{};
        std::exception_ptr error;
        Lane get_return_object() { return Lane{Handle::from_promise(*this)}; }
        std::suspend_always initial_suspend() noexcept {return {};}
        std::suspend_always final_suspend() noexcept {return {};}
        std::suspend_always yield_value(const Event& e) noexcept {event=e; return {};}
        void unhandled_exception() noexcept {error=std::current_exception();}
        void return_value(T value) {result=std::move(value);}
    };
    using Handle=std::coroutine_handle<promise_type>;
    Lane() = default;
    Lane(const Lane&) = delete;
    Lane& operator=(const Lane&) = delete;
    Lane(Lane&& o) noexcept : handle_(std::exchange(o.handle_,{})) {}
    Lane& operator=(Lane&& o) noexcept {
        if(this != &o) {if(handle_) handle_.destroy(); handle_=std::exchange(o.handle_,{});}
        return *this;
    }
    ~Lane() {if(handle_)handle_.destroy();}
    Event round(Round expected) {
        step();
        if(handle_.done() || handle_.promise().event.round!=expected)
            throw std::invalid_argument("v7 membership transcript round");
        return handle_.promise().event;
    }
    T finish() {
        step();
        if(!handle_.done()) throw std::invalid_argument("incomplete v7 membership transcript");
        return std::move(handle_.promise().result);
    }
private:
    explicit Lane(Handle h) : handle_(h) {}
    void step() {
        if(!handle_ || handle_.done()) throw std::logic_error("finished v7 membership transcript");
        handle_.resume();
        if(handle_.promise().error) std::rethrow_exception(handle_.promise().error);
    }
    Handle handle_{};
};

Lane<Signature> prove_lane(const PublicParams&, const Ring&, const Seed& digest,
                           size_t index, const SecretKey&, const std::vector<uint8_t>& msg,
                           const Seed& rnd, Feed&);
Lane<bool> verify_lane(const PublicParams&, const Ring&, const Seed& digest,
                       const std::vector<uint8_t>& msg, const Signature&, Feed&);
} // namespace bloom::shared_v7
