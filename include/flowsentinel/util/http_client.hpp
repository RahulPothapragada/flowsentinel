#pragma once

#include <string>

namespace flowsentinel {
namespace util {

struct HttpResponse {
    int status = 0;
    std::string body;
};

// Parse "http://host[:port][/path]" into pieces. Returns false for a
// non-http scheme (e.g. https) or a malformed authority. Default port 80,
// default path "/".
bool parse_http_url(const std::string& url, std::string& host, int& port, std::string& path);

// Blocking HTTP/1.1 request over plain TCP with Connection: close and a
// bounded connect / send / recv timeout (milliseconds). `method` is "GET"
// or "POST"; `body` is sent only when non-empty. Fills `out` with the
// response status code and body on success. Returns false on any
// socket-level failure (unresolvable host, connect timeout, I/O error).
//
// Plain HTTP only — no TLS. For HTTPS endpoints front them with a
// TLS-terminating relay or forward proxy (DD-039).
bool http_request(const std::string& method, const std::string& host, int port,
                  const std::string& path, const std::string& body, int timeout_ms,
                  HttpResponse& out);

}  // namespace util
}  // namespace flowsentinel
