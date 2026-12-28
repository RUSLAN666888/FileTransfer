
#include "transport/endpoint.h"

#include <algorithm>

namespace transport
{

infra::Result<Endpoint> Endpoint::from_ipv4(const std::array<std::uint8_t, ipv4_address_size>& address, std::uint16_t port)
{
    Endpoint endpoint;
    endpoint.address_family = AddressFamily::ipv4;
    std::copy(address.begin(), address.end(), endpoint.address.begin());
    endpoint.port = port;
    endpoint.scope_id = 0;

    return endpoint;
}

infra::Result<Endpoint> Endpoint::from_ipv6(const std::array<std::uint8_t, ipv6_address_size>& address, std::uint16_t port, std::uint32_t scope_id)
{
    Endpoint endpoint;
    endpoint.address_family = AddressFamily::ipv6;
    endpoint.address = address;
    endpoint.port = port;
    endpoint.scope_id = scope_id;

    return endpoint;
}

bool Endpoint::is_ipv4() const noexcept { return address_family == AddressFamily::ipv4; }

bool Endpoint::is_ipv6() const noexcept { return address_family == AddressFamily::ipv6; }

bool Endpoint::is_link_local() const noexcept
{
    if (is_ipv4())
    {
        return address[0] == 169 && address[1] == 254;
    }

    return address[0] == 0xFE && (address[1] & 0xC0) == 0x80;
}

} // namespace transport
