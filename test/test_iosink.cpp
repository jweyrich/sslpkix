#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include "sslpkix/iosink.h"

#include <openssl/bio.h>

#include <algorithm>
#include <fstream>
#include <filesystem>
#include <cstring>
#include <iterator>
#include <memory>
#include <random>
#include <sstream>
#include <type_traits>

using namespace sslpkix;

// Test fixture for creating temporary files
class TempFileFixture {
public:
    TempFileFixture() : temp_filename("temp_" + std::to_string(std::random_device()()) + ".tmp") {}

    ~TempFileFixture() {
        cleanup();
    }

    TempFileFixture(const TempFileFixture&) = delete;
    TempFileFixture& operator=(const TempFileFixture&) = delete;
    TempFileFixture(TempFileFixture&&) = delete;
    TempFileFixture& operator=(TempFileFixture&&) = delete;

    void create_test_file(const std::string& content) {
        std::ofstream file(temp_filename);
        file << content;
        file.close();
    }

    void cleanup() {
        if (std::filesystem::exists(temp_filename)) {
            std::filesystem::remove(temp_filename);
        }
    }

    const std::string temp_filename;
};

// IoSink and BioWrapper free their BIO with the same deleter.
static_assert(std::is_same_v<IoSink::Deleter, BioDeleter>);

TEST_CASE("IoSink Base Class", "[IoSink]") {
    class TestableIoSink : public IoSink {
    public:
        void transfer_handle_ownership(BIO* bio) {
            // This will transfer ownership of the BIO handle to this IoSink instance
            // and it will be freed when the IoSink is destroyed.
            IoSink::reset_handle(bio);
        }
    };

    SECTION("Default constructor") {
        TestableIoSink sink;
        REQUIRE(sink.handle() == nullptr);
        REQUIRE_FALSE(sink.is_open());
        REQUIRE(sink.source() == "<IoSink>");
        REQUIRE(sink.read_all() == "");
    }

    SECTION("Handle management") {
        TestableIoSink sink;

        // Create a memory BIO for testing
        BIO* test_bio = BIO_new(BIO_s_mem());
        REQUIRE(test_bio != nullptr);

        sink.transfer_handle_ownership(test_bio);
        REQUIRE(sink.handle() == test_bio);
        REQUIRE(sink.is_open());

        sink.close();
        REQUIRE(sink.handle() == nullptr);
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Copy/move operations are deleted") {
        // This test ensures the class is not copyable/movable
        STATIC_REQUIRE_FALSE(std::is_copy_constructible_v<IoSink>);
        STATIC_REQUIRE_FALSE(std::is_copy_assignable_v<IoSink>);
        STATIC_REQUIRE_FALSE(std::is_move_constructible_v<IoSink>);
        STATIC_REQUIRE_FALSE(std::is_move_assignable_v<IoSink>);
    }
}

TEST_CASE("FileSink", "[FileSink]") {
    TempFileFixture fixture;

    SECTION("Default constructor") {
        FileSink sink;
        REQUIRE(sink.handle() == nullptr);
        REQUIRE_FALSE(sink.is_open());
        REQUIRE(sink.source().empty());
    }

    SECTION("Open and read file - std::string version") {
        const std::string test_content = "Hello, World!\nThis is a test file.";
        fixture.create_test_file(test_content);

        FileSink sink;
        REQUIRE_NOTHROW(sink.open(fixture.temp_filename, "r"));
        REQUIRE(sink.is_open());
        REQUIRE(sink.source() == fixture.temp_filename);

        std::string content = sink.read_all();
        REQUIRE(content == test_content);

        sink.close();
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Open and read file - C-string version") {
        const std::string test_content = "C-string test content";
        fixture.create_test_file(test_content);

        FileSink sink;
        REQUIRE_NOTHROW(sink.open(fixture.temp_filename.c_str(), "r"));
        REQUIRE(sink.is_open());
        REQUIRE(sink.source() == fixture.temp_filename);

        std::string content = sink.read_all();
        REQUIRE(content == test_content);
    }

    SECTION("Open non-existent file throws exception") {
        FileSink sink;
        REQUIRE_THROWS_AS(sink.open("non_existent_file.txt", "r"), std::runtime_error);
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Read from closed file throws exception") {
        FileSink sink;
        REQUIRE_THROWS_AS(sink.read_all(), std::runtime_error);
    }

    SECTION("File positioning - seek and tell") {
        const std::string test_content = "0123456789ABCDEF";
        fixture.create_test_file(test_content);

        FileSink sink;
        sink.open(fixture.temp_filename, "r");

        // Test initial position
        REQUIRE(sink.tell() == 0);

        // Test seeking
        REQUIRE_NOTHROW(sink.seek(5));
        REQUIRE(sink.tell() == 5);

        // Test rewind
        REQUIRE_NOTHROW(sink.rewind());
        REQUIRE(sink.tell() == 0);

        // Test seeking to end
        REQUIRE_NOTHROW(sink.seek(test_content.length()));
        REQUIRE(sink.tell() == static_cast<int>(test_content.length()));
    }

    SECTION("Seek on closed file throws exception") {
        FileSink sink;
        REQUIRE_THROWS_AS(sink.seek(0), std::logic_error);
    }

    SECTION("Tell on closed file throws exception") {
        FileSink sink;
        REQUIRE_THROWS_AS(sink.tell(), std::logic_error);
    }

    SECTION("Large file reading") {
        // Create a file larger than the buffer size (4KB)
        std::string large_content;
        for (int i = 0; i < 5000; ++i) {
            large_content += "A";
        }
        fixture.create_test_file(large_content);

        FileSink sink;
        sink.open(fixture.temp_filename, "r");

        std::string content = sink.read_all();
        REQUIRE(content.length() == 5000);
        REQUIRE(content == large_content);
    }

    SECTION("Write mode writes through the BIO") {
        // Include a NUL byte and more than one 4 KiB read buffer of data.
        std::string content(5000, 'w');
        content[100] = '\0';

        FileSink sink;
        REQUIRE_NOTHROW(sink.open(fixture.temp_filename, "wb"));
        REQUIRE(sink.is_open());
        REQUIRE_NOTHROW(sink << content);
        sink.close();

        std::ifstream file(fixture.temp_filename, std::ios::binary);
        const std::string written((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        REQUIRE(written == content);
    }

    SECTION("A file written with operator<< reads back with read_all") {
        const std::string content = "line 1\nline 2\n";

        FileSink writer;
        writer.open(fixture.temp_filename, "w");
        writer << content;
        writer.close();

        FileSink reader;
        reader.open(fixture.temp_filename, "r");
        REQUIRE(reader.read_all() == content);
    }
}

TEST_CASE("MemorySink", "[MemorySink]") {

    SECTION("Default constructor") {
        MemorySink sink;
        REQUIRE(sink.handle() == nullptr);
        REQUIRE_FALSE(sink.is_open());
        REQUIRE(sink.source() == "<MemorySink>");
        REQUIRE(sink.buffer() == nullptr);
        REQUIRE(sink.size() == 0);
    }

    SECTION("Read-only memory sink with explicit size") {
        const char* test_data = "Hello, Memory!";
        const int test_size = std::strlen(test_data);

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(test_data, test_size));
        REQUIRE(sink.is_open());
        REQUIRE(sink.buffer() != nullptr);
        REQUIRE(sink.buffer() != test_data); // the sink keeps its own copy
        REQUIRE(std::memcmp(sink.buffer(), test_data, test_size) == 0);
        REQUIRE(sink.size() == test_size);

        std::string content = sink.read_all();
        REQUIRE(content == std::string(test_data));

        sink.close();
        REQUIRE_FALSE(sink.is_open());
        REQUIRE(sink.buffer() == nullptr);
        REQUIRE(sink.size() == 0);
    }

    SECTION("Read-only memory sink does not depend on the caller's buffer") {
        char source_data[] = "original contents";
        const int source_size = static_cast<int>(std::strlen(source_data));

        MemorySink sink;
        sink.open_ro(source_data, source_size);

        // Overwrite the caller's buffer: the sink must still read what it was given.
        std::memset(source_data, 'X', source_size);
        REQUIRE(sink.read_all() == "original contents");
    }

    SECTION("Read-only memory sink outlives a temporary std::string") {
        MemorySink sink;
        sink.open_ro(std::string("temporary string contents").c_str());
        // The temporary is destroyed at the end of the full expression above.
        REQUIRE(sink.read_all() == "temporary string contents");
    }

    SECTION("Read-only memory sink with automatic size calculation") {
        const char* test_data = "Auto-sized string";

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(test_data));
        REQUIRE(sink.is_open());
        REQUIRE(sink.buffer() != test_data); // the sink keeps its own copy
        REQUIRE(sink.size() == static_cast<int>(std::strlen(test_data)));
        REQUIRE(std::memcmp(sink.buffer(), test_data, sink.size()) == 0);

        std::string content = sink.read_all();
        REQUIRE(content == std::string(test_data));
    }

    SECTION("Read-only memory sink with binary data") {
        const char binary_data[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05};
        const int binary_size = sizeof(binary_data);

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(binary_data, binary_size));
        REQUIRE(sink.is_open());
        REQUIRE(sink.size() == binary_size);

        std::string content = sink.read_all();
        REQUIRE(content.length() == binary_size);
        REQUIRE(std::memcmp(content.data(), binary_data, binary_size) == 0);
    }

    SECTION("Read-only memory sink with null buffer throws") {
        MemorySink sink;
        REQUIRE_THROWS_AS(sink.open_ro(nullptr), std::invalid_argument);
        REQUIRE_FALSE(sink.is_open());

        // Also test with explicit size - should still throw due to null buffer
        REQUIRE_THROWS_AS(sink.open_ro(nullptr, 10), std::invalid_argument);
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Read-only memory sink with zero size throws") {
        const char* test_data = "some data";
        MemorySink sink;
        REQUIRE_THROWS_AS(sink.open_ro(test_data, 0), std::invalid_argument);
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Read-write memory sink") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE(sink.is_open());
        REQUIRE(sink.buffer() == nullptr);
        REQUIRE(sink.size() == 0);

        // Initially empty
        std::string content = sink.read_all();
        REQUIRE(content.empty());

        sink.close();
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Read from closed memory sink throws exception") {
        MemorySink sink;
        REQUIRE_THROWS_AS(sink.read_all(), std::logic_error);
    }

    SECTION("Empty string handling") {
        const char* empty_string = "";

        MemorySink sink;
        // Empty string should now throw due to zero size check
        REQUIRE_THROWS_AS(sink.open_ro(empty_string), std::logic_error);
        REQUIRE_FALSE(sink.is_open());
    }

    SECTION("Large memory buffer") {
        std::string large_data(10000, 'X');

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(large_data.c_str(), large_data.length()));
        REQUIRE(sink.is_open());
        REQUIRE(sink.size() == static_cast<int>(large_data.length()));

        std::string content = sink.read_all();
        REQUIRE(content == large_data);
    }

    SECTION("Multiple opens on same sink") {
        const char* first_data = "First data";
        const char* second_data = "Second data set";

        MemorySink sink;

        // First open
        sink.open_ro(first_data);
        REQUIRE(sink.read_all() == std::string(first_data));

        // Second open should replace the first
        sink.open_ro(second_data);
        REQUIRE(sink.read_all() == std::string(second_data));
        REQUIRE(sink.size() == static_cast<int>(std::strlen(second_data)));
    }
}

TEST_CASE("Polymorphic behavior", "[Polymorphism]") {

    SECTION("FileSink through IoSink pointer") {
        TempFileFixture fixture;
        const std::string test_content = "Polymorphic test";
        fixture.create_test_file(test_content);

        auto sink = std::make_unique<FileSink>();
        sink->open(fixture.temp_filename, "r");

        IoSink* base_ptr = sink.get();
        REQUIRE(base_ptr->is_open());
        REQUIRE(base_ptr->read_all() == test_content);
        REQUIRE(base_ptr->source() == fixture.temp_filename);

        base_ptr->close();
        REQUIRE_FALSE(base_ptr->is_open());
    }

    SECTION("MemorySink through IoSink pointer") {
        const char* test_data = "Memory polymorphic test";

        auto sink = std::make_unique<MemorySink>();
        sink->open_ro(test_data);

        IoSink* base_ptr = sink.get();
        REQUIRE(base_ptr->is_open());
        REQUIRE(base_ptr->read_all() == std::string(test_data));
        REQUIRE(base_ptr->source() == "<MemorySink>");

        base_ptr->close();
        REQUIRE_FALSE(base_ptr->is_open());
    }
}

TEST_CASE("Error handling and edge cases", "[ErrorHandling]") {

    // SECTION("BIO allocation failure simulation") {
    //     // Note: It's difficult to simulate BIO allocation failure without
    //     // modifying the OpenSSL library or using dependency injection.
    //     // This section would typically require mocking or fault injection.
    //     INFO("BIO allocation failure tests would require mocking infrastructure");
    // }

    SECTION("File operations on invalid handles") {
        FileSink sink;
        // Attempting operations on unopened sink
        REQUIRE_THROWS(sink.read_all());
        REQUIRE_THROWS(sink.seek(0));
        REQUIRE_THROWS(sink.tell());
    }

    SECTION("Memory operations on invalid handles") {
        MemorySink sink;
        // Attempting operations on unopened sink
        REQUIRE_THROWS(sink.read_all());
    }

    SECTION("Resource cleanup on exception") {
        TempFileFixture fixture;
        fixture.create_test_file("test");

        FileSink sink;
        sink.open(fixture.temp_filename, "r");
        REQUIRE(sink.is_open());

        // Destructor should clean up properly even if exception occurs
        // This is automatically tested by RAII
    }
}

TEST_CASE("Stream operators", "[StreamOperators]") {
    SECTION("operator<<(IoSink&, const std::string&)") {
        MemorySink sink;
        sink.open_rw();

        const std::string test_string = "Hello, stream!";
        REQUIRE_NOTHROW(sink << test_string);

        std::string content = sink.read_all();
        REQUIRE(content == test_string);
    }

    SECTION("operator>>(IoSink&, std::string&)") {
        const std::string test_string = "Stream into string";
        MemorySink sink;
        sink.open_ro(test_string.c_str());

        std::string result;
        REQUIRE_NOTHROW(sink >> result);
        REQUIRE(result == test_string);
    }

    SECTION("operator<<(std::ostream&, IoSink&)") {
        const std::string test_string = "IoSink to ostream";
        MemorySink sink;
        sink.open_ro(test_string.c_str());

        std::stringstream ss;
        REQUIRE_NOTHROW(ss << sink);
        REQUIRE(ss.str() == test_string);
    }

    SECTION("operator>>(std::istream&, IoSink&)") {
        const std::string test_string = "istream to IoSink";
        std::stringstream ss(test_string);

        MemorySink sink;
        sink.open_rw();

        REQUIRE_NOTHROW(ss >> sink);

        std::string content = sink.read_all();
        REQUIRE(content == test_string);
    }
}

TEST_CASE("Stream operators handle empty and chunk-aligned input", "[StreamOperators]") {
    SECTION("operator<<(IoSink&, const std::string&) accepts an empty string") {
        MemorySink sink;
        sink.open_rw();

        REQUIRE_NOTHROW(sink << std::string());
        REQUIRE_NOTHROW(sink << "");
        REQUIRE(sink.read_all().empty());
    }

    SECTION("operator>>(std::istream&, IoSink&) copies inputs of 0, 1024, 1500 and 2048 bytes") {
        for (size_t size : {size_t{0}, size_t{1024}, size_t{1500}, size_t{2048}}) {
            INFO("input size: " << size);
            std::string input(size, '\0');
            for (size_t i = 0; i < size; ++i) {
                input[i] = static_cast<char>('A' + (i % 26));
            }
            std::stringstream ss(input);

            MemorySink sink;
            sink.open_rw();

            REQUIRE_NOTHROW(ss >> sink);
            REQUIRE(sink.read_all() == input);
        }
    }
}

TEST_CASE("Stream operators preserve binary data", "[StreamOperators]") {
    // Every byte value, repeated so the data spans more than one 1024-byte chunk.
    std::string binary;
    for (int round = 0; round < 5; ++round) {
        for (int b = 0; b < 256; ++b) {
            binary.push_back(static_cast<char>(b));
        }
    }

    SECTION("operator<<(std::ostream&, IoSink&) keeps embedded NUL bytes") {
        const std::string small{'A', '\0', 'B', 'C'};
        MemorySink sink;
        sink.open_rw();
        sink << small;

        std::stringstream out;
        REQUIRE_NOTHROW(out << sink);
        REQUIRE(out.str() == small);
    }

    SECTION("binary round-trip through every operator") {
        std::stringstream in(binary);
        MemorySink sink;
        sink.open_rw();
        REQUIRE_NOTHROW(in >> sink);

        std::stringstream out;
        REQUIRE_NOTHROW(out << sink);
        REQUIRE(out.str() == binary);

        MemorySink sink2;
        sink2.open_rw();
        REQUIRE_NOTHROW(sink2 << binary);
        std::string result;
        REQUIRE_NOTHROW(sink2 >> result);
        REQUIRE(result == binary);
    }
}

namespace {

// A source BIO whose reads first ask the caller to retry a set number of
// times, then return the payload, then report EOF. A negative retry count
// asks the caller to retry forever.
struct RetryBioState {
    int retries_left = 0;
    std::string payload;
    size_t offset = 0;
};

int retry_bio_read(BIO* bio, char* out, int len) {
    auto* state = static_cast<RetryBioState*>(BIO_get_data(bio));
    BIO_clear_retry_flags(bio);
    if (state->retries_left != 0) {
        if (state->retries_left > 0) {
            --state->retries_left;
        }
        BIO_set_retry_read(bio);
        return -1;
    }
    const size_t remaining = state->payload.size() - state->offset;
    const size_t n = std::min(static_cast<size_t>(len), remaining);
    std::memcpy(out, state->payload.data() + state->offset, n);
    state->offset += n;
    return static_cast<int>(n);
}

int retry_bio_create(BIO* bio) {
    BIO_set_init(bio, 1);
    return 1;
}

struct BioMethodDeleter {
    void operator()(BIO_METHOD* method) const noexcept { BIO_meth_free(method); }
};

// Exposes reset_handle so a test can hand a FileSink any BIO.
class AdoptingFileSink : public FileSink {
public:
    void adopt(BIO* bio) { reset_handle(bio); }
};

} // namespace

TEST_CASE("FileSink::read_all handles retryable BIO errors", "[FileSink]") {
    // Declared before the sink so the method outlives the BIO that uses it.
    std::unique_ptr<BIO_METHOD, BioMethodDeleter> method(
        BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "retry test BIO"));
    REQUIRE(method);
    REQUIRE(BIO_meth_set_read(method.get(), retry_bio_read) == 1);
    REQUIRE(BIO_meth_set_create(method.get(), retry_bio_create) == 1);

    RetryBioState state;
    BIO* bio = BIO_new(method.get());
    REQUIRE(bio != nullptr);
    BIO_set_data(bio, &state);

    AdoptingFileSink sink;
    sink.adopt(bio);

    SECTION("up to max_read_retries retries in a row are absorbed") {
        state.retries_left = FileSink::max_read_retries;
        state.payload = "data after retries";
        REQUIRE(sink.read_all() == state.payload);
    }

    SECTION("endless retries throw instead of spinning forever") {
        state.retries_left = -1;
        REQUIRE_THROWS_AS(sink.read_all(), std::runtime_error);
    }
}
