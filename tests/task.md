# Onii Ramdisk Integration Tasks

- [x] Read Onii C# source and identify portable logic
- [x] Write implementation plan
- [x] Add `ssh_open_try_passwords()` to path_a_ssh_helpers.c
- [x] Add declaration to path_a_ssh_internal.h
- [x] Update path_a_ssh.c to use dual-password connect + iproxy
- [x] Add two new test cases to test_ssh_jailbreak.c
- [x] Run `make test-mocks` and verify 0 failures
