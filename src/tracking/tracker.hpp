#ifndef TRACKER_HPP
#define TRACKER_HPP

struct Tracker {
    NTSTATUS init();
    void cleanup();
};

inline Tracker tracker{};

#endif // TRACKER_HPP