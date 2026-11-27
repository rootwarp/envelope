//! The errno texts of Go `syscall.Errno.Error`, copied from
//! `src/syscall/zerrors_darwin_arm64.go` and `src/syscall/zerrors_linux_amd64.go`
//! of go1.26.6.
//!
//! The tables are Go source. The Go licence (BSD-3-Clause) applies to them,
//! not the MIT licence of this repository. The full text of the Go licence is
//! in `crates/envelope-filetxn/src/GO-LICENSE`.
//!
//! The index of a text is its errno number, as in the Go array. An empty
//! text is a number that the Go table does not have. Go gives `errno N` for
//! such a number and for a number after the end of the table.
//!
//! The errno numbers and texts depend on the operating system and on the
//! architecture. Only the two release targets have a table. A build for each
//! other target stops, so that no binary prints a text that is not the Go text.

/// The errno texts of Go for darwin on arm64.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const ERRNO_TEXTS: &[&str] = &[
    "",                                                // 0
    "operation not permitted",                         // 1
    "no such file or directory",                       // 2
    "no such process",                                 // 3
    "interrupted system call",                         // 4
    "input/output error",                              // 5
    "device not configured",                           // 6
    "argument list too long",                          // 7
    "exec format error",                               // 8
    "bad file descriptor",                             // 9
    "no child processes",                              // 10
    "resource deadlock avoided",                       // 11
    "cannot allocate memory",                          // 12
    "permission denied",                               // 13
    "bad address",                                     // 14
    "block device required",                           // 15
    "resource busy",                                   // 16
    "file exists",                                     // 17
    "cross-device link",                               // 18
    "operation not supported by device",               // 19
    "not a directory",                                 // 20
    "is a directory",                                  // 21
    "invalid argument",                                // 22
    "too many open files in system",                   // 23
    "too many open files",                             // 24
    "inappropriate ioctl for device",                  // 25
    "text file busy",                                  // 26
    "file too large",                                  // 27
    "no space left on device",                         // 28
    "illegal seek",                                    // 29
    "read-only file system",                           // 30
    "too many links",                                  // 31
    "broken pipe",                                     // 32
    "numerical argument out of domain",                // 33
    "result too large",                                // 34
    "resource temporarily unavailable",                // 35
    "operation now in progress",                       // 36
    "operation already in progress",                   // 37
    "socket operation on non-socket",                  // 38
    "destination address required",                    // 39
    "message too long",                                // 40
    "protocol wrong type for socket",                  // 41
    "protocol not available",                          // 42
    "protocol not supported",                          // 43
    "socket type not supported",                       // 44
    "operation not supported",                         // 45
    "protocol family not supported",                   // 46
    "address family not supported by protocol family", // 47
    "address already in use",                          // 48
    "can't assign requested address",                  // 49
    "network is down",                                 // 50
    "network is unreachable",                          // 51
    "network dropped connection on reset",             // 52
    "software caused connection abort",                // 53
    "connection reset by peer",                        // 54
    "no buffer space available",                       // 55
    "socket is already connected",                     // 56
    "socket is not connected",                         // 57
    "can't send after socket shutdown",                // 58
    "too many references: can't splice",               // 59
    "operation timed out",                             // 60
    "connection refused",                              // 61
    "too many levels of symbolic links",               // 62
    "file name too long",                              // 63
    "host is down",                                    // 64
    "no route to host",                                // 65
    "directory not empty",                             // 66
    "too many processes",                              // 67
    "too many users",                                  // 68
    "disc quota exceeded",                             // 69
    "stale NFS file handle",                           // 70
    "too many levels of remote in path",               // 71
    "RPC struct is bad",                               // 72
    "RPC version wrong",                               // 73
    "RPC prog. not avail",                             // 74
    "program version wrong",                           // 75
    "bad procedure for program",                       // 76
    "no locks available",                              // 77
    "function not implemented",                        // 78
    "inappropriate file type or format",               // 79
    "authentication error",                            // 80
    "need authenticator",                              // 81
    "device power is off",                             // 82
    "device error",                                    // 83
    "value too large to be stored in data type",       // 84
    "bad executable (or shared library)",              // 85
    "bad CPU type in executable",                      // 86
    "shared library version mismatch",                 // 87
    "malformed Mach-o file",                           // 88
    "operation canceled",                              // 89
    "identifier removed",                              // 90
    "no message of desired type",                      // 91
    "illegal byte sequence",                           // 92
    "attribute not found",                             // 93
    "bad message",                                     // 94
    "EMULTIHOP (Reserved)",                            // 95
    "no message available on STREAM",                  // 96
    "ENOLINK (Reserved)",                              // 97
    "no STREAM resources",                             // 98
    "not a STREAM",                                    // 99
    "protocol error",                                  // 100
    "STREAM ioctl timeout",                            // 101
    "operation not supported on socket",               // 102
    "policy not found",                                // 103
    "state not recoverable",                           // 104
    "previous owner died",                             // 105
    "interface output queue is full",                  // 106
];

/// The errno texts of Go for Linux on amd64.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const ERRNO_TEXTS: &[&str] = &[
    "",                                                  // 0
    "operation not permitted",                           // 1
    "no such file or directory",                         // 2
    "no such process",                                   // 3
    "interrupted system call",                           // 4
    "input/output error",                                // 5
    "no such device or address",                         // 6
    "argument list too long",                            // 7
    "exec format error",                                 // 8
    "bad file descriptor",                               // 9
    "no child processes",                                // 10
    "resource temporarily unavailable",                  // 11
    "cannot allocate memory",                            // 12
    "permission denied",                                 // 13
    "bad address",                                       // 14
    "block device required",                             // 15
    "device or resource busy",                           // 16
    "file exists",                                       // 17
    "invalid cross-device link",                         // 18
    "no such device",                                    // 19
    "not a directory",                                   // 20
    "is a directory",                                    // 21
    "invalid argument",                                  // 22
    "too many open files in system",                     // 23
    "too many open files",                               // 24
    "inappropriate ioctl for device",                    // 25
    "text file busy",                                    // 26
    "file too large",                                    // 27
    "no space left on device",                           // 28
    "illegal seek",                                      // 29
    "read-only file system",                             // 30
    "too many links",                                    // 31
    "broken pipe",                                       // 32
    "numerical argument out of domain",                  // 33
    "numerical result out of range",                     // 34
    "resource deadlock avoided",                         // 35
    "file name too long",                                // 36
    "no locks available",                                // 37
    "function not implemented",                          // 38
    "directory not empty",                               // 39
    "too many levels of symbolic links",                 // 40
    "",                                                  // 41
    "no message of desired type",                        // 42
    "identifier removed",                                // 43
    "channel number out of range",                       // 44
    "level 2 not synchronized",                          // 45
    "level 3 halted",                                    // 46
    "level 3 reset",                                     // 47
    "link number out of range",                          // 48
    "protocol driver not attached",                      // 49
    "no CSI structure available",                        // 50
    "level 2 halted",                                    // 51
    "invalid exchange",                                  // 52
    "invalid request descriptor",                        // 53
    "exchange full",                                     // 54
    "no anode",                                          // 55
    "invalid request code",                              // 56
    "invalid slot",                                      // 57
    "",                                                  // 58
    "bad font file format",                              // 59
    "device not a stream",                               // 60
    "no data available",                                 // 61
    "timer expired",                                     // 62
    "out of streams resources",                          // 63
    "machine is not on the network",                     // 64
    "package not installed",                             // 65
    "object is remote",                                  // 66
    "link has been severed",                             // 67
    "advertise error",                                   // 68
    "srmount error",                                     // 69
    "communication error on send",                       // 70
    "protocol error",                                    // 71
    "multihop attempted",                                // 72
    "RFS specific error",                                // 73
    "bad message",                                       // 74
    "value too large for defined data type",             // 75
    "name not unique on network",                        // 76
    "file descriptor in bad state",                      // 77
    "remote address changed",                            // 78
    "can not access a needed shared library",            // 79
    "accessing a corrupted shared library",              // 80
    ".lib section in a.out corrupted",                   // 81
    "attempting to link in too many shared libraries",   // 82
    "cannot exec a shared library directly",             // 83
    "invalid or incomplete multibyte or wide character", // 84
    "interrupted system call should be restarted",       // 85
    "streams pipe error",                                // 86
    "too many users",                                    // 87
    "socket operation on non-socket",                    // 88
    "destination address required",                      // 89
    "message too long",                                  // 90
    "protocol wrong type for socket",                    // 91
    "protocol not available",                            // 92
    "protocol not supported",                            // 93
    "socket type not supported",                         // 94
    "operation not supported",                           // 95
    "protocol family not supported",                     // 96
    "address family not supported by protocol",          // 97
    "address already in use",                            // 98
    "cannot assign requested address",                   // 99
    "network is down",                                   // 100
    "network is unreachable",                            // 101
    "network dropped connection on reset",               // 102
    "software caused connection abort",                  // 103
    "connection reset by peer",                          // 104
    "no buffer space available",                         // 105
    "transport endpoint is already connected",           // 106
    "transport endpoint is not connected",               // 107
    "cannot send after transport endpoint shutdown",     // 108
    "too many references: cannot splice",                // 109
    "connection timed out",                              // 110
    "connection refused",                                // 111
    "host is down",                                      // 112
    "no route to host",                                  // 113
    "operation already in progress",                     // 114
    "operation now in progress",                         // 115
    "stale file handle",                                 // 116
    "structure needs cleaning",                          // 117
    "not a XENIX named type file",                       // 118
    "no XENIX semaphores available",                     // 119
    "is a named type file",                              // 120
    "remote I/O error",                                  // 121
    "disk quota exceeded",                               // 122
    "no medium found",                                   // 123
    "wrong medium type",                                 // 124
    "operation canceled",                                // 125
    "required key not available",                        // 126
    "key has expired",                                   // 127
    "key has been revoked",                              // 128
    "key was rejected by service",                       // 129
    "owner died",                                        // 130
    "state not recoverable",                             // 131
    "operation not possible due to RF-kill",             // 132
];

/// `ENOENT`: the path does not exist. The number is the same on the two
/// targets.
pub(crate) const ENOENT: i32 = 2;

/// `EEXIST`: the path exists. The number is the same on the two targets.
pub(crate) const EEXIST: i32 = 17;

/// `EINVAL`: the argument is not valid. The number is the same on the two
/// targets.
pub(crate) const EINVAL: i32 = 22;

/// `ENOTSUP`: the operation is not supported.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const ENOTSUP: i32 = 45;

/// `ENOTSUP`: the operation is not supported. On Linux it is `EOPNOTSUPP`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const ENOTSUP: i32 = 95;

#[cfg(not(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64")
)))]
compile_error!(
    "no Go errno table for this target: src/errno.rs has the tables of \
     zerrors_darwin_arm64.go and zerrors_linux_amd64.go of go1.26.6 only"
);
