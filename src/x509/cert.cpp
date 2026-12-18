#include "sslpkix/x509/cert.h"
#include <chrono>
#include <limits>

namespace sslpkix {
namespace detail {

time_t asn1_time_to_time_t(const ASN1_TIME* time) {
    struct tm tm = {};
    // Requires OpenSSL 1.1.0 or later
    if (!ASN1_TIME_to_tm(time, &tm)) {
        // Conversion failed
        return static_cast<time_t>(-1);
    }

    // The fields of tm are in UTC. timegm() would convert them, but it is
    // POSIX and MSVC lacks it, and mktime() would treat them as local time.
    // The C++20 calendar types do the same arithmetic portably.
    using namespace std::chrono;
    const year_month_day date{
        year{tm.tm_year + 1900},
        month{static_cast<unsigned>(tm.tm_mon + 1)},
        day{static_cast<unsigned>(tm.tm_mday)}};
    if (!date.ok()) {
        return static_cast<time_t>(-1);
    }
    const sys_seconds instant = sys_days{date}
        + hours{tm.tm_hour} + minutes{tm.tm_min} + seconds{tm.tm_sec};
    const auto count = instant.time_since_epoch().count();

    // A 32-bit time_t cannot hold dates past 2038.
    if (count < std::numeric_limits<time_t>::min() || count > std::numeric_limits<time_t>::max()) {
        return static_cast<time_t>(-1);
    }
    return static_cast<time_t>(count);
}

} // namespace detail
} // namespace sslpkix
