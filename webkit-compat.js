import { int64 } from "./int64.js";

const ELF_MAGIC = 0x464c457f;
const PT_LOAD = 1;
const PF_X = 1;
const DT_NULL = 0;
const DT_RELA = 7;
const DT_RELASZ = 8;
const DT_RELAENT = 9;
const DT_SYMTAB = 6;
const DT_STRTAB = 5;
const DT_HASH = 4;
const DT_SYMENT = 11;
const DT_JMPREL = 23;
const DT_PLTRELSZ = 2;
const DT_PLTREL = 20;
const DT_RELA_COUNT = 0x6ffffff9;
const R_X86_64_GLOB_DAT = 6;
const R_X86_64_JUMP_SLOT = 7;

const GADGET_BYTES = {
  "add rax, rcx": [0x48, 0x01, 0xc8],
  "cmp [rcx], eax": [0x39, 0x01],
  "inc dword [rax]": [0xff, 0x00],
  "mov [rdi], eax": [0x89, 0x07],
  "mov [rdi], rax": [0x48, 0x89, 0x07],
  "mov [rdi], rsi": [0x48, 0x89, 0x37],
  "mov rax, [rax]": [0x48, 0x8b, 0x00],
  "pop r8": [0x41, 0x58, 0xc3],
  "pop r9": [0x41, 0x59, 0xc3],
  "pop rax": [0x58, 0xc3],
  "pop rcx": [0x59, 0xc3],
  "pop rdi": [0x5f, 0xc3],
  "pop rdx": [0x5a, 0xc3],
  "pop rsi": [0x5e, 0xc3],
  "pop rsp": [0x5c, 0xc3],
  ret: [0xc3],
  "seta al": [0x0f, 0x97, 0xc0],
  "setb al": [0x0f, 0x92, 0xc0],
  "sete al": [0x0f, 0x94, 0xc0],
  "setg al": [0x0f, 0x9f, 0xc0],
  "setl al": [0x0f, 0x9c, 0xc0],
  "shl rax, 3": [0x48, 0xc1, 0xe0, 0x03],
  "shl rax, 4": [0x48, 0xc1, 0xe0, 0x04],
};

const SYSCALL_SYMBOLS = {
  0x003: ["read"],
  0x004: ["write"],
  0x005: ["open"],
  0x006: ["close"],
  0x00a: ["unlink"],
  0x014: ["getpid"],
  0x018: ["getuid"],
  0x01e: ["accept"],
  0x05d: ["select"],
  0x061: ["socket"],
  0x062: ["connect"],
  0x068: ["bind"],
  0x069: ["setsockopt"],
  0x06a: ["listen"],
  0x0bd: ["fstat"],
  0x0c4: ["getdirentries", "getdents"],
  0x1dd: ["mmap"],
  0x215: ["sceKernelJitShmCreate"],
  0x216: ["sceKernelJitShmAlias"],
  0x249: ["sceKernelIsInSandbox"],
  0x24f: ["sceKernelDlsym"],
};

function u8(p, address) {
  return p.read1(address) & 0xff;
}

function u16(p, address) {
  return (u8(p, address) | (u8(p, address.add32(1)) << 8)) >>> 0;
}

function u32(p, address) {
  return p.read4(address) >>> 0;
}

function u64(p, address) {
  const value = p.read8(address);
  return (BigInt(value.low >>> 0) | (BigInt(value.hi >>> 0) << 32n)) & 0xffffffffffffffffn;
}

function add64(base, offset) {
  return base.add32(Number(offset & 0xffffffffn));
}

function toHex(value) {
  return "0x" + value.toString(16);
}

function isElf(p, base) {
  return u32(p, base) === ELF_MAGIC;
}

function readString(p, address, limit = 128) {
  let result = "";
  for (let i = 0; i < limit; i++) {
    const byte = u8(p, address.add32(i));
    if (byte === 0) return result;
    result += String.fromCharCode(byte);
  }
  return result;
}

function readElf(p, base) {
  if (!isElf(p, base)) throw new Error("not an ELF image at " + toHex(base));

  const phoff = u64(p, base.add32(0x20));
  const phentsize = u16(p, base.add32(0x36));
  const phnum = u16(p, base.add32(0x38));
  if (phentsize !== 0x38 || phnum === 0 || phnum > 0x40)
    throw new Error("implausible ELF program headers at " + toHex(base));

  let dynamicOffset = null;
  const executableSegments = [];
  for (let i = 0; i < phnum; i++) {
    const header = add64(base, phoff + BigInt(i * phentsize));
    const type = u32(p, header);
    if (type === 2) dynamicOffset = u64(p, header.add32(0x10));
    if (type === PT_LOAD) {
      const flags = u32(p, header.add32(4));
      const offset = u64(p, header.add32(8));
      const vaddr = u64(p, header.add32(0x10));
      const memsz = u64(p, header.add32(0x28));
      if ((flags & PF_X) !== 0 && memsz <= 0x4000000n)
        executableSegments.push({ offset, vaddr, memsz });
    }
  }
  if (dynamicOffset === null)
    throw new Error("ELF has no PT_DYNAMIC at " + toHex(base));

  const dynamic = new Map();
  const dynamicBase = add64(base, dynamicOffset);
  for (let offset = 0; offset < 0x4000; offset += 0x10) {
    const tag = u64(p, dynamicBase.add32(offset));
    if (tag === BigInt(DT_NULL)) break;
    dynamic.set(tag, u64(p, dynamicBase.add32(offset + 8)));
  }

  const symtab = dynamic.get(BigInt(DT_SYMTAB));
  const strtab = dynamic.get(BigInt(DT_STRTAB));
  const hash = dynamic.get(BigInt(DT_HASH));
  const syment = dynamic.get(BigInt(DT_SYMENT)) || 0x18n;
  if (!symtab || !strtab || syment < 0x10n)
    throw new Error("ELF has no usable dynamic symbol table at " + toHex(base));

  const absolute = (value) =>
    value < 0x20000000n ? add64(base, value) : new int64(Number(value & 0xffffffffn), Number((value >> 32n) & 0xffffffffn));

  let symbolCount = 0x80000;
  if (hash) symbolCount = u32(p, absolute(hash).add32(4));
  if (symbolCount === 0 || symbolCount > 0x80000)
    throw new Error("ELF has an implausible symbol count at " + toHex(base));

  const symbols = new Map();
  const strings = absolute(strtab);
  const symbolsBase = absolute(symtab);
  for (let i = 0; i < symbolCount; i++) {
    const symbol = add64(symbolsBase, BigInt(i) * syment);
    const nameOffset = u32(p, symbol);
    if (nameOffset === 0) continue;
    const name = readString(p, strings.add32(nameOffset));
    if (name) symbols.set(name, u64(p, symbol.add32(8)));
  }

  const relocations = [];
  const addRelocations = (address, size, entrySize) => {
    if (!address || !size || entrySize < 0x18) return;
    const count = Number(size / entrySize);
    if (count > 0x100000) return;
    for (let i = 0; i < count; i++) {
      const entry = add64(absolute(address), BigInt(i) * entrySize);
      const offset = u64(p, entry);
      const info = u64(p, entry.add32(8));
      relocations.push({
        offset,
        symbolIndex: Number(info >> 32n),
        type: Number(info & 0xffn),
      });
    }
  };

  const rela = dynamic.get(BigInt(DT_RELA));
  const relaSize = dynamic.get(BigInt(DT_RELASZ)) || 0n;
  const relaEnt = dynamic.get(BigInt(DT_RELAENT)) || 0x18n;
  addRelocations(rela, relaSize, relaEnt);

  const jmprel = dynamic.get(BigInt(DT_JMPREL));
  const jmprelSize = dynamic.get(BigInt(DT_PLTRELSZ)) || 0n;
  const pltrel = dynamic.get(BigInt(DT_PLTREL));
  if (pltrel === 7n) addRelocations(jmprel, jmprelSize, relaEnt);

  const relaCount = dynamic.get(BigInt(DT_RELA_COUNT));
  if (relaCount && relaCount < BigInt(relocations.length))
    relocations.length = Number(relaCount);

  return {
    base,
    dynamic,
    symbols,
    symbolsBase,
    strings,
    syment,
    relocations,
    executableSegments,
  };
}

function symbolOffset(elf, names) {
  for (const name of names) {
    const value = elf.symbols.get(name);
    if (value !== undefined) return value;
  }
  return null;
}

function findElfBase(p, address, symbolName, searchBytes = 0x2000000) {
  const addressValue =
    (BigInt(address.hi >>> 0) << 32n) | BigInt(address.low >>> 0);
  const first = addressValue & ~0x3fffn;
  for (let offset = 0n; offset <= BigInt(searchBytes); offset += 0x4000n) {
    const candidate = first - offset;
    if (candidate < 0n) break;
    const base = new int64(Number(candidate & 0xffffffffn), Number((candidate >> 32n) & 0xffffffffn));
    if (!isElf(p, base)) continue;
    try {
      const elf = readElf(p, base);
      const value = symbolOffset(elf, [symbolName]);
      if (value !== null && add64(base, value).toString() === address.toString())
        return elf;
    } catch (e) {
      // Candidate was not a complete ELF image.
    }
  }
  throw new Error("could not locate ELF containing " + symbolName + " at " + toHex(address));
}

function findWebKitElf(p, constructorAddress) {
  const addressValue =
    (BigInt(constructorAddress.hi >>> 0) << 32n) |
    BigInt(constructorAddress.low >>> 0);
  const first = addressValue & ~0x3fffn;
  for (let offset = 0n; offset <= 0x2000000n; offset += 0x4000n) {
    const candidate = first - offset;
    if (candidate < 0n) break;
    const base = new int64(Number(candidate & 0xffffffffn), Number((candidate >> 32n) & 0xffffffffn));
    if (!isElf(p, base)) continue;
    try {
      const elf = readElf(p, base);
      for (const segment of elf.executableSegments) {
        const start = candidate + segment.vaddr;
        const end = start + segment.memsz;
        if (addressValue >= start && addressValue < end) return elf;
      }
    } catch (e) {
      // Candidate was not a complete ELF image.
    }
  }
  throw new Error("could not locate WebKit ELF from native constructor " + toHex(constructorAddress));
}

function findImport(elf, p, names) {
  for (const relocation of elf.relocations) {
    if (
      relocation.type !== R_X86_64_GLOB_DAT &&
      relocation.type !== R_X86_64_JUMP_SLOT
    )
      continue;
    const symbol = add64(elf.symbolsBase, BigInt(relocation.symbolIndex) * elf.syment);
    const nameOffset = u32(p, symbol);
    if (nameOffset === 0) continue;
    const name = readString(p, elf.strings.add32(nameOffset));
    if (!names.includes(name)) continue;
    const slot = add64(elf.base, relocation.offset);
    return { slot, value: p.read8(slot), name };
  }
  throw new Error("WebKit ELF does not import " + names.join(" or "));
}

function scanGadgets(p, elf) {
  const found = {};
  const pending = new Map(Object.entries(GADGET_BYTES));
  for (const segment of elf.executableSegments) {
    const segmentBase = add64(elf.base, segment.vaddr);
    const size = Number(segment.memsz);
    for (let offset = 0; offset + 8 <= size && pending.size; offset += 8) {
      const value = p.read8(segmentBase.add32(offset));
      const tail =
        offset + 8 < size ? p.read4(segmentBase.add32(offset + 8)) : 0;
      const bytes = [
        value.low & 0xff,
        (value.low >>> 8) & 0xff,
        (value.low >>> 16) & 0xff,
        (value.low >>> 24) & 0xff,
        value.hi & 0xff,
        (value.hi >>> 8) & 0xff,
        (value.hi >>> 16) & 0xff,
        (value.hi >>> 24) & 0xff,
        tail & 0xff,
        (tail >>> 8) & 0xff,
        (tail >>> 16) & 0xff,
        (tail >>> 24) & 0xff,
      ];
      for (let index = 0; index < 8 && pending.size; index++) {
        for (const [name, pattern] of pending) {
          if (pattern.length > bytes.length - index) continue;
          if (pattern.every((byte, i) => bytes[index + i] === byte)) {
            found[name] = segmentBase.add32(offset + index);
            pending.delete(name);
          }
        }
      }
    }
  }

  if (pending.size)
    throw new Error("WebKit ELF is missing gadgets: " + Array.from(pending.keys()).join(", "));
  return found;
}

function resolveSyscalls(p, kernelElf) {
  const syscalls = {};
  const missing = [];
  for (const [numberText, names] of Object.entries(SYSCALL_SYMBOLS)) {
    const offset = symbolOffset(kernelElf, names);
    if (offset === null) {
      missing.push(numberText);
      continue;
    }
    syscalls[Number(numberText)] = add64(kernelElf.base, offset);
  }
  if (missing.length)
    throw new Error("libkernel is missing syscall symbols for " + missing.join(", "));
  return syscalls;
}

export async function resolveWebKitCompatibility(p, constructorAddress) {
  if (!constructorAddress || constructorAddress.low === 0)
    throw new Error("native constructor address is unavailable");

  const webkitElf = findWebKitElf(p, constructorAddress);
  const memsetImport = findImport(webkitElf, p, ["memset"]);
  const stackGuardImport = findImport(webkitElf, p, ["__stack_chk_guard"]);
  const libcElf = findElfBase(p, memsetImport.value, "memset");
  const kernelElf = findElfBase(p, stackGuardImport.value, "__stack_chk_guard");

  const setjmp = symbolOffset(libcElf, ["setjmp", "_setjmp"]);
  const longjmp = symbolOffset(libcElf, ["longjmp", "_longjmp"]);
  if (setjmp === null || longjmp === null)
    throw new Error("libc is missing setjmp or longjmp");

  const pthreadCreate = symbolOffset(kernelElf, [
    "pthread_create_name_np",
    "pthread_create",
  ]);
  const pthreadJoin = symbolOffset(kernelElf, ["pthread_join"]);
  if (pthreadCreate === null || pthreadJoin === null)
    throw new Error("libkernel is missing pthread_create or pthread_join");

  return {
    webkitBase: webkitElf.base,
    libcBase: libcElf.base,
    kernelBase: kernelElf.base,
    setjmp: add64(libcElf.base, setjmp),
    longjmp: add64(libcElf.base, longjmp),
    pthreadCreate: add64(kernelElf.base, pthreadCreate),
    pthreadJoin: add64(kernelElf.base, pthreadJoin),
    gadgets: scanGadgets(p, webkitElf),
    syscalls: resolveSyscalls(p, kernelElf),
  };
}
