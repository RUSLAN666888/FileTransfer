#include "transport/tcp/tcp_transport.h"

#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/dispatch.hpp>
#include <asio/post.hpp>

#include <functional>
#include <memory>
#include <string>
#include <utility>

namespace transport
{
namespace
{

infra::Error make_error(const asio::error_code& ec) { return infra::Error{std::string(ec.category().name()) + ":" + std::to_string(ec.value()) + ": " + ec.message()}; }

struct OperationCancellation
{
    asio::cancellation_signal signal;
    std::unique_ptr<std::stop_callback<std::function<void()>>> stop_callback;
};

void bind_stop_token(std::stop_token token, const std::shared_ptr<OperationCancellation>& operation, asio::any_io_executor executor)
{
    if (!token.stop_possible())
        return;

    operation->stop_callback =
        std::make_unique<std::stop_callback<std::function<void()>>>(token,
                                                                    [weak_operation = std::weak_ptr<OperationCancellation>(operation), executor = std::move(executor)]() mutable
                                                                    {
                                                                        // stop_callback may run on an arbitrary thread. Emit the
                                                                        // cancellation signal on the operation's serialized executor.
                                                                        asio::post(executor,
                                                                                   [weak_operation]()
                                                                                   {
                                                                                       if (const auto locked = weak_operation.lock())
                                                                                           locked->signal.emit(asio::cancellation_type::terminal);
                                                                                   });
                                                                    });
}

} // namespace

TcpTransport::TcpTransport(asio::ip::tcp::socket socket) : socket_(std::move(socket)) {}

TcpTransport::~TcpTransport()
{
    // The owner must have drained all operations before destroying this object.
    asio::error_code ignored;
    socket_.cancel(ignored);
    socket_.shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
    socket_.close(ignored);
}

void TcpTransport::async_read_some(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, ReadHandler handler)
{
    if (!handler)
        return;

    asio::post(socket_.get_executor(),
               [this, buffer, cancellation_token, handler = std::move(handler)]() mutable
               {
                   if (close_requested_.load(std::memory_order_acquire))
                   {
                       handler(infra::Error{"transport is closed"});
                       return;
                   }

                   if (cancellation_token.stop_requested())
                   {
                       handler(infra::Error{"read operation cancelled"});
                       return;
                   }

                   if (read_pending_)
                   {
                       handler(infra::Error{"a read operation is already pending"});
                       return;
                   }

                   if (buffer.empty())
                   {
                       handler(ReadResult{0, false});
                       return;
                   }

                   read_pending_ = true;
                   auto operation = std::make_shared<OperationCancellation>();
                   bind_stop_token(cancellation_token, operation, socket_.get_executor());

                   socket_.async_read_some(asio::buffer(buffer.data(), buffer.size()),
                                           asio::bind_cancellation_slot(operation->signal.slot(),
                                                                        [this, operation, handler = std::move(handler)](const asio::error_code& ec, std::size_t transferred) mutable
                                                                        {
                                                                            read_pending_ = false;

                                                                            if (ec == asio::error::eof)
                                                                                handler(ReadResult{transferred, true});
                                                                            else if (ec == asio::error::operation_aborted)
                                                                                handler(infra::Error{"read operation cancelled or transport closed"});
                                                                            else if (ec)
                                                                                handler(make_error(ec));
                                                                            else
                                                                                handler(ReadResult{transferred, false});
                                                                        }));
               });
}

void TcpTransport::async_write_some(std::span<const std::uint8_t> buffer, std::stop_token cancellation_token, WriteHandler handler)
{
    if (!handler)
        return;

    asio::post(socket_.get_executor(),
               [this, buffer, cancellation_token, handler = std::move(handler)]() mutable
               {
                   if (close_requested_.load(std::memory_order_acquire))
                   {
                       handler(infra::Error{"transport is closed"});
                       return;
                   }

                   if (cancellation_token.stop_requested())
                   {
                       handler(infra::Error{"write operation cancelled"});
                       return;
                   }

                   if (write_pending_)
                   {
                       handler(infra::Error{"a write operation is already pending"});
                       return;
                   }

                   if (buffer.empty())
                   {
                       handler(std::size_t{0});
                       return;
                   }

                   write_pending_ = true;
                   auto operation = std::make_shared<OperationCancellation>();
                   bind_stop_token(cancellation_token, operation, socket_.get_executor());

                   socket_.async_write_some(
                       asio::buffer(buffer.data(), buffer.size()),
                       asio::bind_cancellation_slot(operation->signal.slot(),
                                                    [this, operation, handler = std::move(handler)](const asio::error_code& ec, std::size_t transferred) mutable
                                                    {
                                                        write_pending_ = false;

                                                        if (ec == asio::error::operation_aborted)
                                                            handler(infra::Error{"write operation cancelled or transport closed"});
                                                        else if (ec)
                                                            handler(make_error(ec));
                                                        else
                                                            handler(transferred);
                                                    }));
               });
}

void TcpTransport::close() noexcept
{
    if (close_requested_.exchange(true, std::memory_order_acq_rel))
        return;

    try
    {
        asio::dispatch(socket_.get_executor(),
                       [this]()
                       {
                           asio::error_code ignored;
                           socket_.cancel(ignored);
                           socket_.shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
                           socket_.close(ignored);
                       });
    }
    catch (...)
    {
        // close() is noexcept. The socket destructor remains the final fallback.
    }
}

} // namespace transport
