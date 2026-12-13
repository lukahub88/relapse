window.KerOffsets = {
    TARGET_WRITE: "0xffffffff81093760",

    // Gadgets used by the current chain.
    POP_RAX_RET: "0xffffffff80498da9",
    POP_RBX_RET: "0xffffffff80465641",
    POP_RCX_RET: "0xffffffff804993ba",
    POP_R11_RET: "0xffffffff81e97eb1",
    MOV_RBX_RAX_RET: "0xffffffff8048703f",
    SWAPGS_SYSRETQ: "0xffffffff8045fd14",

    // Micro-spray settings.
    SPRAY_COUNT: 100,
    ARRAY_BYTES: 768,
};

// Confirmed offsets for firmware 14.22. Fields marked as null still require
// validation and must not be used as real values.
window.KRW = {
    firmware: "14.22",
    built: "2026_1027",
    status: "NO_OFFSETS_VERIFIED",
    supported: true,
    addressSemantics: "PARTIAL",
    policy:
        "Do not execute the exploit until every required 14.22 offset is verified.",
    kernelData: 0x00ce0000,
    allproc: 0x035b9ea0,
    rootvnode: 0x03e3b510,
    securityFlags: 0x01a84064,

    kaslr: {
        mode: "rtmsg2",
        retStatic: 0x00b06869,
        retLow16: 0x6869,
        window: { lo: 0x00afeaf1, hi: 0x00b14191 },
        retSlot: 184,
        verifyByAllproc: true,
    },

    aio: {
        source: "scan-13.60",
        waiterSize: 0x38,
        groupWaiters: 0x50,
        groupSize: 0x58,
        requestSize: 0x28,
        group: { num: 0x00, state: 0x08, waiters: 0x50 },
        idTable: { pages: 0x220, slotStride: 0x30, entryType: 0x160 },
    },
    proc: { pid: 0x0bc, ucred: 0x040, fd: 0x048, aioInfo: 0x0c48, dynlib: 0x3e8 },
    kernelPid: 0,
    ucred: {
        uid: 0x04,
        ruid: 0x08,
        svuid: 0x0c,
        ngroups: 0x10,
        rgid: 0x14,
        svgid: 0x18,
        sceAuthId: 0x58,
        sceCaps: 0x60,
        sceCaps1: 0x68,
        sceAttrs: 0x80,
    },
    sysCoreAuthId: { lo: 0x00000007, hi: 0x48000000 },
    filedesc: { files: 0x00, cdir: 0x08, rdir: 0x10, jdir: 0x18 },
    filedescTable: { nfiles: 0x00, ofiles: 0x08, entryStride: 0x30, fileData: 0x00 },
    pipe: {
        count: 0x00,
        in: 0x04,
        out: 0x08,
        size: 0x0c,
        buffer: 0x10,
        pair: 0xe8,
        defaultSize: 0x4000,
    },
    dynlib: {
        syscallStart: 0xf0,
        syscallEnd: 0xf8,
        restrictFlags: 0x118,
        libkernelRef: 0x18,
    },
    vmsapce: { pRoot: 0x1d0, vmPmap: 0x2e8 },

    // Pending values: the 13.60 references help locate the same data in
    // firmware 14.22, but must not be used directly.
    oid: null,
    oidHint: {
        originalKind: 0x80048002,
        writableKind: 0x70048002,
        v1360: {
            aBase: 0x028cef68,
            bBase: 0x028cee40,
            cBase: 0x02bf1c38,
            cMib: [9, 8],
        },
        scanWindow: 0x00100000,
        scanBaseHint: 0x028cef68,
    },
    walkCounter: null,
    walkCounterHint: { addr1360: 0x03d831b8, mib: [9, 7] },
    nodeMutex: null,
    nodeMutexHint: { v1360: 0x01a9bab8 },
    rodataProbe: null,
    rodataProbeHint: {
        rva1360: 0x01379d6c,
        text: "_aio_submit_cmd\u0000_aio_multi_wait",
    },

    gadgetmap: null,
    syscall_map: null,
    wk: null,

    tuning: {
        waiters: 18,
        requests: 13,
        churnBefore: 32,
        churnAfter: 256,
        sprays: 64,
        workerBlockers: 24,
        waitTimeoutUs: 10000,
    },

    missing: [
        "oid.a/b/c (absolute sysctl_oid addresses in 14.22 rodata)",
        "walkCounter.addr (mib [9,7])",
        "nodeMutex",
        "rodataProbe.rva (_aio_submit_cmd text)",
        "gadgetmap / syscall_map (RVA in 14.22 libkernel)",
        "wk_* (WebKit offsets for 14.22)",
    ],
};

if (typeof module !== "undefined" && module.exports) {
    module.exports = window.KRW;
}