Linux System Programming & Security Labs (C)

Student: Lukonde Salome Musenge<br>
Course: Operating System Concepts & System Programming (SEC 2211)<br>
Institution: Zambia University of Technology

C system programming and security experiments covering file descriptors, file permissions, inter-process communication (IPC) and TCP server security.

Repository structure

```text
SEC2211-Practical-2/
├── README.md
├── docs/          Technical report and presentation
├── evidence/      Test outputs and system call traces
├── week1/
│   ├── q1/        File descriptor inspection tool
│   └── q2/        File permissions and access control lab
└── week2/
    ├── q3/        Security event logger and TOCTOU demo
    └── q4/        TCP client and server
```

Week 2: IPC Logging & TCP Server Security (Q3 & Q4)

Built in C on Linux. Everything runs on localhost only.

Q3: Security event logger

Three producer processes send events to one audit logger through POSIX shared memory.

- Race condition: without locking, log entries were lost, including security alerts.
- Fix: a semaphore lets only one producer write at a time.
- TOCTOU (Time-of-Check to Time-of-Use): showed a symlink attack and fixed it with a safer file open.

Q4: TCP client and server

Tested a deliberately weak server (v1), then hardened it (v2).

- Invalid command: v1 accepted it, v2 rejects it.
- Oversized event detail: v1 crashed, v2 rejects it and stays up.
- Repeated disconnects: v1 leaked file descriptors, v2 does not.
- Idle client: v1 blocked others, v2 times out after 5 seconds.

Limitations: handles one client at a time, with no encryption or authentication.

Run it

```bash
cd week2/q3 && make
cd ../q4 && make
```