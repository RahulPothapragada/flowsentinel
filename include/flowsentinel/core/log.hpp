#pragma once

#include <spdlog/spdlog.h>

#include <utility>

// Thin façade over the underlying logging backend.
//
// Call sites use these wrappers (e.g. `flowsentinel::log::info(...)`) so
// that swapping the backend (DD-012) requires changes only to this header
// and `core/logger.cpp`. No other module should reference spdlog symbols
// directly. See docs/integration_notes.md.
//
// Compile-time format-string checking is preserved by forwarding through
// spdlog::format_string_t.
namespace flowsentinel {
namespace log {

template <typename... Args>
inline void trace(spdlog::format_string_t<Args...> fmt, Args&&... args) {
    spdlog::trace(fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void debug(spdlog::format_string_t<Args...> fmt, Args&&... args) {
    spdlog::debug(fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void info(spdlog::format_string_t<Args...> fmt, Args&&... args) {
    spdlog::info(fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void warn(spdlog::format_string_t<Args...> fmt, Args&&... args) {
    spdlog::warn(fmt, std::forward<Args>(args)...);
}

template <typename... Args>
inline void error(spdlog::format_string_t<Args...> fmt, Args&&... args) {
    spdlog::error(fmt, std::forward<Args>(args)...);
}

}  // namespace log
}  // namespace flowsentinel
