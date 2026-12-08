#pragma once

#include <array>
#include <cerrno>
#include <cstdint>
#include <csignal>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace packed_device {
using Packet = std::vector<uint8_t>;
inline constexpr size_t packet_limit = 4u << 20;

inline void transfer(int fd, uint8_t* dst, size_t n) {
    while (n) {
        const auto count = ::read(fd, dst, n);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("device channel closed before completing round");
        dst += count;
        n -= static_cast<size_t>(count);
    }
}

inline void transmit(int fd, const uint8_t* src, size_t n) {
    while (n) {
        const auto count = ::send(fd, src, n, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("sending device round failed");
        src += count;
        n -= static_cast<size_t>(count);
    }
}

inline Packet receive(int fd) {
    std::array<uint8_t, 4> header{};
    transfer(fd, header.data(), header.size());
    size_t n = 0;
    for (size_t i = 0; i < header.size(); ++i) n |= size_t(header[i]) << (8 * i);
    if (n > packet_limit) throw std::runtime_error("oversize device round");
    Packet payload(n);
    transfer(fd, payload.data(), n);
    return payload;
}

inline void send(int fd, const Packet& payload) {
    if (payload.size() > packet_limit) throw std::runtime_error("oversize device round");
    std::array<uint8_t, 4> header{};
    for (size_t i = 0; i < header.size(); ++i)
        header[i] = static_cast<uint8_t>(payload.size() >> (8 * i));
    transmit(fd, header.data(), header.size());
    transmit(fd, payload.data(), payload.size());
}

// One exec for one device and one attempt. Abandoning the attempt closes its
// channel, kills the worker if still running and reaps it before any retry.
class Worker {
public:
    Worker(const std::string& chain, const std::filesystem::path& directory,
           const std::filesystem::path& executable = "/proc/self/exe",
           const char* mode = "device-joint") {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0)
            throw std::runtime_error("creating device channel failed");
        pid = ::fork();
        if (pid == 0) {
            if (::dup2(pair[1], STDIN_FILENO) < 0 || ::dup2(pair[1], STDOUT_FILENO) < 0) _exit(120);
            ::close(pair[0]);
            ::close(pair[1]);
            ::execl(executable.c_str(), executable.c_str(), mode,
                    chain.c_str(), directory.c_str(), static_cast<char*>(nullptr));
            _exit(121);
        }
        ::close(pair[1]);
        if (pid < 0) {
            ::close(pair[0]);
            throw std::runtime_error("forking device failed");
        }
        channel = pair[0];
    }

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;
    ~Worker() {
        ::close(channel);
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            int status;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
    void write(const Packet& packet) const { send(channel, packet); }
    Packet read() const { return receive(channel); }
    void finish() {
        int status;
        pid_t done;
        do { done = ::waitpid(pid, &status, 0); } while (done < 0 && errno == EINTR);
        if (done < 0) throw std::runtime_error("waiting for device failed");
        pid = -1;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            throw std::runtime_error("independent device rejected joint proof");
    }
private:
    pid_t pid = -1;
    int channel = -1;
};
}
