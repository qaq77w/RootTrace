package com.yg.roottrace.ipc;

interface IAdbShellService {
    int getUid();
    String runCommand(String command);
}
