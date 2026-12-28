#ifndef TRANSPORT_ENDPOINT_H
#define TRANSPORT_ENDPOINT_H

#include <array>
#include <cstdint>

#include "infra/result.h"

namespace transport
{

enum class AddressFamily
{
    ipv4,
    ipv6
};

struct Endpoint
{
    static constexpr std::size_t ipv4_address_size = 4;
    static constexpr std::size_t ipv6_address_size = 16;

    AddressFamily address_family = AddressFamily::ipv4;
    std::array<std::uint8_t, ipv6_address_size> address{};
    std::uint16_t port = 0;
    std::uint32_t scope_id = 0;

    [[nodiscard]]
    static infra::Result<Endpoint> from_ipv4(const std::array<std::uint8_t, ipv4_address_size>& address, std::uint16_t port);

    [[nodiscard]]
    static infra::Result<Endpoint> from_ipv6(const std::array<std::uint8_t, ipv6_address_size>& address, std::uint16_t port, std::uint32_t scope_id = 0);

    [[nodiscard]]
    bool is_ipv4() const noexcept;

    [[nodiscard]]
    bool is_ipv6() const noexcept;

    [[nodiscard]]
    bool is_link_local() const noexcept;
};

} // namespace transport

#endif
