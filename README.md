Student: Lukonde Salome Musenge  
Course: Operating System Concepts & System Programming (SEC 2211)  
Institution: Zambia University of Technology
This repository contains low-level C system programming implementation, file descriptor manipulations, and POSIX system call security experiments for Week 1 (Questions 1 & 2) and week 2 (IPC Logging & TCP Server Security (Q3 & Q4))
.. text 
SEC2211-Practical-2/
├── README.md               <- Project documentation & setup instructions
├── docs/                   <- Technical report and submission presentation
├── evidence/               <- Raw system call execution traces (strace logs)
└── week1/
    ├── q1/                 <- File Descriptor Inspection Tool
    │   ├── secinspect.c    <- Source code inspecting FDs (STDIN, STDOUT, STDERR, open file)
    │   └── sample.txt      <- Test data file
    └── q2/                 <- File Permissions & Access Control Lab
        ├── no_access.txt   <- Permission-restricted test file (chmod 000)
        ├── read_test.txt   <- Readable test file
        └── secinspect      <- Compiled inspection binary

Week 2: IPC Logging & TCP Server Security (Q3 & Q4)

Built in C on Linux. Everything runs on localhost only.

Q3: Security event logger
Three producer processes send events to one audit logger through POSIX shared memory.
-Race condition:without locking, log entries were lost, including security alerts.
-Fix:a semaphore lets only one producer write at a time.
-TOCTOU (Time-of-Check to Time-of-Use): showed a symlink attack and fixed it with a safer file open.

### Q4: TCP client and server
Tested a deliberately weak server (v1), then hardened it (v2).

| Test | v1 | v2 |
|---|---|---|
| Invalid command | Accepted | Rejected |
| Oversized event detail | Server crashed | Rejected, stays up |
| Repeated disconnects | File descriptor leak | No leak |
| Idle client | Blocks others | Times out after 5s |

Limitations:handles one client at a time, with no encryption or authentication.
 Run it
bash
cd week2/q3 && make
cd ../q4 && make

