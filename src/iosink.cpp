#include "sslpkix/iosink.h"

#include <algorithm>
#include <limits>

namespace sslpkix {

namespace {

// Writes all `size` bytes to the BIO, retrying on short writes.
// BIO_write takes an int length, so larger buffers are written in int-sized pieces.
// A zero-length write is a no-op: BIO_write returns 0 for it, which would look like a failure.
void bio_write_all(BIO* bio, const char* data, size_t size) {
    constexpr size_t max_chunk = static_cast<size_t>(std::numeric_limits<int>::max());

    while (size > 0) {
        const int len = static_cast<int>(std::min(size, max_chunk));
        const int ret = BIO_write(bio, data, len);
        if (ret == -2)
            throw error::iosink::IosBaseFailure("BIO_write is not implemented for this BIO");
        if (ret <= 0)
            throw error::iosink::IosBaseFailure("BIO_write failed");
        data += ret;
        size -= static_cast<size_t>(ret);
    }
}

void bio_flush(BIO* bio) {
    // BIO_flush returns 1 on success, 0 on failure, -1 on EOF
    if (BIO_flush(bio) != 1)
        throw error::iosink::IosBaseFailure("BIO_flush failed");
}

} // namespace

IoSink& operator<<(IoSink& sink, const std::string& str) {
    bio_write_all(sink.handle(), str.data(), str.size());
    bio_flush(sink.handle());
    return sink;
}

IoSink& operator>>(IoSink& sink, std::string& str) {
    char buf[1024];
    int ret = 0;

    do {
        ret = BIO_read(sink.handle(), buf, sizeof(buf));
        if (ret > 0)
            str.append(buf, ret);
    } while (ret > 0);

    // man BIO_read - http://www.manpagez.com/man/3/BIO_read/
    // NOTES
    // 		A 0 or -1 return is not necessarily an indication of an error. In
    // 		particular when the source/sink is non-blocking or of a certain type it
    // 		may merely be an indication that no data is currently available and
    // 		that the application should retry the operation later.

    if (ret == -1)
        ; // EOF?
    else if (ret == -2)
        throw error::iosink::IosBaseFailure("BIO_read is not implemented for this BIO");

    return sink;
}

std::ostream& operator<<(std::ostream& stream, IoSink& sink) {
    char buf[1024];
    int ret = 0;

    do {
        ret = BIO_read(sink.handle(), buf, sizeof(buf));
        if (ret > 0) {
            // write() rather than operator<<, so embedded NUL bytes are kept.
            stream.write(buf, ret);
        }
    } while (ret > 0);

    if (ret == -1)
        ; // EOF?
    else if (ret == -2)
        throw error::iosink::IosBaseFailure("BIO_read is not implemented for this BIO");

    return stream;
}

std::istream& operator>>(std::istream& stream, IoSink& sink) {
    char buf[1024];

    // The last read() may return fewer bytes than requested, or none at all
    // when the input size is a multiple of the buffer size. Check gcount()
    // so a partial chunk is written and an empty one is skipped.
    while (stream.read(buf, sizeof(buf)) || stream.gcount() > 0) {
        bio_write_all(sink.handle(), buf, static_cast<size_t>(stream.gcount()));
    }

    bio_flush(sink.handle());
    return stream;
}

} // namespace sslpkix
