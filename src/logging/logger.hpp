#ifndef LOGGER_HPP
#define LOGGER_HPP

struct log_manager {
    static NTSTATUS init();
    static void write(_In_z_ _Printf_format_string_ const char* format, ...);
    static void shutdown();
};



#ifdef DBG
#undef DBG
#endif
#define DBG(...) (::log_manager::write(__VA_ARGS__))

#endif // LOGGER_HPP