#pragma once

namespace network::config
{
inline constexpr const char* base_hosts[] = {
    "api.neverlose.cc",
    "api2.neverlose.cc"
};

inline constexpr char redirect_host[] = "";
inline constexpr unsigned short redirect_port = 443;

inline constexpr unsigned refresh_seconds = 30;
inline constexpr unsigned lease_seconds = 120;
inline constexpr wchar_t registry_path[] = L"SOFTWARE\\Bebra-DMP\\Network";
inline constexpr wchar_t registry_kernel_path[] = L"\\Registry\\Machine\\SOFTWARE\\Bebra-DMP\\Network";
inline constexpr wchar_t registry_value[] = L"ResolvedTargets";
}
