using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using static Il2CppDumper.ArmUtils;

namespace Il2CppDumper
{
    public sealed class Macho64 : Il2Cpp
    {
        private static readonly byte[] FeatureBytes1 = { 0x2, 0x0, 0x80, 0xD2 };//MOV X2, #0
        private static readonly byte[] FeatureBytes2 = { 0x3, 0x0, 0x80, 0x52 };//MOV W3, #0
        private const int MaxMetadataFallbackCandidates = 24;
        private const long MaxReasonableRegistrationCount = 0x400000;
        private readonly List<MachoSection64Bit> sections = new();
        private readonly ulong vmaddr;
        private const long MaxReasonableModuleMethodCount = 0x200000;
        private int lastImageCount;
        private int lastTypeDefinitionsCount;

        public Macho64(Stream stream) : base(stream)
        {
            Position += 16; //skip magic, cputype, cpusubtype, filetype
            var ncmds = ReadUInt32();
            Position += 12; //skip sizeofcmds, flags, reserved
            for (var i = 0; i < ncmds; i++)
            {
                var pos = Position;
                var cmd = ReadUInt32();
                var cmdsize = ReadUInt32();
                switch (cmd)
                {
                    case 0x19: //LC_SEGMENT_64
                        var segname = Encoding.UTF8.GetString(ReadBytes(16)).TrimEnd('\0');
                        if (segname == "__TEXT") //__PAGEZERO
                        {
                            vmaddr = ReadUInt64();
                        }
                        else
                        {
                            Position += 8;
                        }
                        Position += 32; //skip vmsize, fileoff, filesize, maxprot, initprot
                        var nsects = ReadUInt32();
                        Position += 4; //skip flags
                        for (var j = 0; j < nsects; j++)
                        {
                            var section = new MachoSection64Bit();
                            sections.Add(section);
                            section.sectname = Encoding.UTF8.GetString(ReadBytes(16)).TrimEnd('\0');
                            Position += 16; //skip segname
                            section.addr = ReadUInt64();
                            section.size = ReadUInt64();
                            section.offset = ReadUInt32();
                            Position += 12; //skip align, reloff, nreloc
                            section.flags = ReadUInt32();
                            Position += 12; //skip reserved1, reserved2, reserved3
                        }
                        break;
                    case 0x2C: //LC_ENCRYPTION_INFO_64
                        Position += 8;
                        var cryptID = ReadUInt32();
                        if (cryptID != 0)
                        {
                            Console.WriteLine("ERROR: This Mach-O executable is encrypted and cannot be processed.");
                        }
                        break;
                }
                Position = pos + cmdsize;//skip
            }
        }

        public override ulong MapVATR(ulong addr)
        {
            var section = sections.FirstOrDefault(x => addr >= x.addr && addr < x.addr + x.size);
            if (section == null)
            {
                throw new InvalidOperationException($"Unable to map VA 0x{addr:X} to a Mach-O section.");
            }
            if (section.sectname == "__bss")
            {
                throw new Exception();
            }
            return addr - section.addr + section.offset;
        }

        public override ulong MapRTVA(ulong addr)
        {
            var section = sections.FirstOrDefault(x => addr >= x.offset && addr <= x.offset + x.size);
            if (section == null)
            {
                return 0;
            }
            if (section.sectname == "__bss")
            {
                throw new Exception();
            }
            return addr - section.offset + section.addr;
        }

        public override bool Search()
        {
            var codeRegistration = 0ul;
            var metadataRegistration = 0ul;
            if (Version < 23)
            {
                var __mod_init_func = sections.First(x => x.sectname == "__mod_init_func");
                var addrs = ReadClassArray<ulong>(__mod_init_func.offset, __mod_init_func.size / 8);
                foreach (var i in addrs)
                {
                    if (i > 0)
                    {
                        var flag = false;
                        var subaddr = 0ul;
                        Position = MapVATR(i);
                        var buff = ReadBytes(4);
                        if (FeatureBytes1.SequenceEqual(buff))
                        {
                            buff = ReadBytes(4);
                            if (FeatureBytes2.SequenceEqual(buff))
                            {
                                Position += 8;
                                var inst = ReadBytes(4);
                                if (IsAdr(inst))
                                {
                                    subaddr = DecodeAdr(i + 16, inst);
                                    flag = true;
                                }
                            }
                        }
                        else
                        {
                            Position += 0xc;
                            buff = ReadBytes(4);
                            if (FeatureBytes2.SequenceEqual(buff))
                            {
                                buff = ReadBytes(4);
                                if (FeatureBytes1.SequenceEqual(buff))
                                {
                                    Position -= 0x10;
                                    var inst = ReadBytes(4);
                                    if (IsAdr(inst))
                                    {
                                        subaddr = DecodeAdr(i + 8, inst);
                                        flag = true;
                                    }
                                }
                            }
                        }
                        if (flag)
                        {
                            var rsubaddr = MapVATR(subaddr);
                            Position = rsubaddr;
                            codeRegistration = DecodeAdrp(subaddr, ReadBytes(4));
                            codeRegistration += DecodeAdd(ReadBytes(4));
                            Position = rsubaddr + 8;
                            metadataRegistration = DecodeAdrp(subaddr + 8, ReadBytes(4));
                            metadataRegistration += DecodeAdd(ReadBytes(4));
                        }
                    }
                }
            }
            if (Version == 23)
            {
                /* ADRP X0, unk
                 * ADD X0, X0, unk
                 * ADR X1, sub
                 * NOP
                 * MOV X2, #0
                 * MOV W3, #0
                 * B sub
                 */
                var __mod_init_func = sections.First(x => x.sectname == "__mod_init_func");
                var addrs = ReadClassArray<ulong>(__mod_init_func.offset, __mod_init_func.size / 8);
                foreach (var i in addrs)
                {
                    if (i > 0)
                    {
                        Position = MapVATR(i) + 16;
                        var buff = ReadBytes(4);
                        if (FeatureBytes1.SequenceEqual(buff))
                        {
                            buff = ReadBytes(4);
                            if (FeatureBytes2.SequenceEqual(buff))
                            {
                                Position -= 16;
                                var subaddr = DecodeAdr(i + 8, ReadBytes(4));
                                var rsubaddr = MapVATR(subaddr);
                                Position = rsubaddr;
                                codeRegistration = DecodeAdrp(subaddr, ReadBytes(4));
                                codeRegistration += DecodeAdd(ReadBytes(4));
                                Position = rsubaddr + 8;
                                metadataRegistration = DecodeAdrp(subaddr + 8, ReadBytes(4));
                                metadataRegistration += DecodeAdd(ReadBytes(4));
                            }
                        }
                    }
                }
            }
            if (Version >= 24)
            {
                /* ADRP X0, unk
                 * ADD X0, X0, unk
                 * ADR X1, sub
                 * NOP
                 * MOV W3, #0
                 * MOV X2, #0
                 * B sub
                 */
                var __mod_init_func = sections.First(x => x.sectname == "__mod_init_func");
                var addrs = ReadClassArray<ulong>(__mod_init_func.offset, __mod_init_func.size / 8);
                foreach (var i in addrs)
                {
                    if (i > 0)
                    {
                        Position = MapVATR(i) + 16;
                        var buff = ReadBytes(4);
                        if (FeatureBytes2.SequenceEqual(buff))
                        {
                            buff = ReadBytes(4);
                            if (FeatureBytes1.SequenceEqual(buff))
                            {
                                Position -= 16;
                                var subaddr = DecodeAdr(i + 8, ReadBytes(4));
                                var rsubaddr = MapVATR(subaddr);
                                Position = rsubaddr;
                                codeRegistration = DecodeAdrp(subaddr, ReadBytes(4));
                                codeRegistration += DecodeAdd(ReadBytes(4));
                                Position = rsubaddr + 8;
                                metadataRegistration = DecodeAdrp(subaddr + 8, ReadBytes(4));
                                metadataRegistration += DecodeAdd(ReadBytes(4));
                            }
                        }
                    }
                }
            }
            if (codeRegistration != 0 && metadataRegistration != 0)
            {
                Console.WriteLine("CodeRegistration : {0:x}", codeRegistration);
                Console.WriteLine("MetadataRegistration : {0:x}", metadataRegistration);
                Init(codeRegistration, metadataRegistration);
                return true;
            }
            return false;
        }

        public override bool PlusSearch(int methodCount, int typeDefinitionsCount, int imageCount)
        {
            lastImageCount = imageCount;
            lastTypeDefinitionsCount = typeDefinitionsCount;
            var sectionHelper = GetSectionHelper(methodCount, typeDefinitionsCount, imageCount);
            var codeRegistration = sectionHelper.FindCodeRegistration();
            var metadataRegistration = sectionHelper.FindMetadataRegistration();
            if (TryAutoPlusInit(codeRegistration, metadataRegistration))
            {
                return true;
            }
            if (metadataRegistration != 0 && TryAutoPlusInit(0, metadataRegistration))
            {
                return true;
            }
            if (SearchMetadataRegistrationFallback(typeDefinitionsCount))
            {
                return true;
            }
            return false;
        }

        public override bool SymbolSearch()
        {
            return false;
        }

        public override ulong GetRVA(ulong pointer)
        {
            return pointer - vmaddr;
        }

        public override SectionHelper GetSectionHelper(int methodCount, int typeDefinitionsCount, int imageCount)
        {
            var data = sections.Where(x =>
                x.sectname == "__const" ||
                x.sectname == "__cstring" ||
                x.sectname == "__data" ||
                x.sectname == "__data_const" ||
                x.sectname == "__auth_ptr").ToArray();
            var code = sections.Where(x => x.flags == 0x80000400).ToArray();
            var bss = sections.Where(x => x.flags == 1u).ToArray();
            var sectionHelper = new SectionHelper(this, methodCount, typeDefinitionsCount, metadataUsagesCount, imageCount);
            sectionHelper.SetSection(SearchSectionType.Exec, code);
            sectionHelper.SetSection(SearchSectionType.Data, data);
            sectionHelper.SetSection(SearchSectionType.Bss, bss);
            return sectionHelper;
        }

        public override bool CheckDump() => false;

        protected override bool TryCreateFallbackCodeRegistration(out Il2CppCodeRegistration codeRegistration)
        {
            codeRegistration = null;
            if (!TryFindCodeGenModulesList(out var start, out var moduleCount))
            {
                return false;
            }
            Console.WriteLine($"Recovered CodeGenModules list : {start:x} (count={moduleCount})");
            codeRegistration = new Il2CppCodeRegistration
            {
                codeGenModulesCount = moduleCount,
                codeGenModules = start
            };
            return true;
        }

        public override ulong ReadUIntPtr()
        {
            var pointer = ReadUInt64();
            if (pointer > vmaddr + 0xFFFFFFFF)
            {
                var addr = Position;
                var section = sections.FirstOrDefault(x => addr >= x.offset && addr <= x.offset + x.size);
                if (section != null && (section.sectname == "__const" || section.sectname == "__data"))
                {
                    var rva = pointer - vmaddr;
                    rva &= 0xFFFFFFFF;
                    pointer = rva + vmaddr;
                }
            }
            return pointer;
        }

        private bool TryAutoPlusInit(ulong codeRegistration, ulong metadataRegistration)
        {
            var originalVersion = Version;
            try
            {
                return AutoPlusInit(codeRegistration, metadataRegistration);
            }
            catch
            {
                Version = originalVersion;
                return false;
            }
            finally
            {
                if (codeRegistration == 0 || metadataRegistration == 0)
                {
                    Version = originalVersion;
                }
            }
        }

        private bool SearchMetadataRegistrationFallback(int typeDefinitionsCount)
        {
            var candidates = CollectMetadataRegistrationCandidates(typeDefinitionsCount);
            Console.WriteLine($"PlusSearch: MachO metadata fallback candidate count={candidates.Count}");
            foreach (var candidate in candidates)
            {
                if (TryAutoPlusInit(0, candidate))
                {
                    Console.WriteLine($"PlusSearch: MachO metadata fallback succeeded ({candidate:x})");
                    return true;
                }
            }
            return false;
        }

        private List<ulong> CollectMetadataRegistrationCandidates(int typeDefinitionsCount)
        {
            var candidates = new List<ulong>();
            foreach (var section in GetReadableDataSections())
            {
                var size = GetReadableSectionSize(section);
                if (size < (int)PointerSize * 12)
                {
                    continue;
                }
                Position = section.offset;
                var pointers = ReadClassArray<ulong>(size / 8);
                for (int i = 10; i < pointers.Length - 2; i++)
                {
                    if ((long)pointers[i] != typeDefinitionsCount)
                    {
                        continue;
                    }
                    var candidate = section.addr + (ulong)i * PointerSize - PointerSize * 10;
                    if (!IsAlignedPointer(candidate) ||
                        !TryMapToDataOffset(candidate, out _) ||
                        candidates.Contains(candidate) ||
                        !IsValidMetadataRegistrationCandidate(candidate, typeDefinitionsCount))
                    {
                        continue;
                    }
                    candidates.Add(candidate);
                    if (candidates.Count >= MaxMetadataFallbackCandidates)
                    {
                        return candidates;
                    }
                }
            }
            foreach (var section in GetReadableDataSections())
            {
                var size = GetReadableSectionSize(section);
                if (size < 0x80)
                {
                    continue;
                }
                for (var offset = 0; offset <= size - 0x80; offset += (int)PointerSize)
                {
                    var candidate = section.addr + (ulong)offset;
                    if (!IsValidMetadataRegistrationCandidate(candidate, typeDefinitionsCount) || candidates.Contains(candidate))
                    {
                        continue;
                    }
                    candidates.Add(candidate);
                    if (candidates.Count >= MaxMetadataFallbackCandidates)
                    {
                        return candidates;
                    }
                }
            }
            return candidates;
        }

        private bool TryFindCodeGenModulesList(out ulong start, out ulong moduleCount)
        {
            start = 0;
            moduleCount = 0;
            long bestScore = long.MinValue;
            foreach (var moduleName in new[] { "mscorlib.dll", "Assembly-CSharp.dll", "Assembly-CSharp-firstpass.dll" })
            {
                var stringVas = FindAllStringVirtualAddresses(moduleName);
                if (stringVas.Count == 0)
                {
                    continue;
                }
                var moduleCandidates = FindAllMappedWords(stringVas).Where(IsValidCodeGenModuleCandidate).Distinct().ToList();
                var entryCandidates = FindAllMappedWords(moduleCandidates).Distinct().ToList();
                foreach (var entry in entryCandidates)
                {
                    if (!TryExpandCodeGenModuleRun(entry, out var runStart, out var runCount))
                    {
                        continue;
                    }
                    EvaluateCodeGenModuleRun(runStart, runCount, ref start, ref moduleCount, ref bestScore);
                }
            }
            return start != 0 && moduleCount != 0;
        }

        private void EvaluateCodeGenModuleRun(ulong runStart, ulong runCount, ref ulong bestStart, ref ulong bestCount, ref long bestScore)
        {
            if (runStart == 0 || runCount < 8)
            {
                return;
            }
            long score = (long)runCount;
            if (lastImageCount > 0)
            {
                score -= Math.Abs((long)runCount - lastImageCount) * 1024L;
            }
            if (score > bestScore)
            {
                bestScore = score;
                bestStart = runStart;
                bestCount = runCount;
            }
        }

        private bool TryExpandCodeGenModuleRun(ulong entry, out ulong runStart, out ulong runCount)
        {
            runStart = 0;
            runCount = 0;
            if (!TryReadCodeGenModuleEntry(entry))
            {
                return false;
            }
            var start = entry;
            while (start >= PointerSize && TryReadCodeGenModuleEntry(start - PointerSize))
            {
                start -= PointerSize;
            }
            var end = entry;
            while (TryReadCodeGenModuleEntry(end + PointerSize))
            {
                end += PointerSize;
            }
            runStart = start;
            runCount = ((end - start) / PointerSize) + 1;
            return true;
        }

        private bool TryReadCodeGenModuleEntry(ulong entryPointer)
        {
            try
            {
                Position = MapVATR(entryPointer);
                var modulePointer = ReadUIntPtr();
                return IsValidCodeGenModuleCandidate(modulePointer);
            }
            catch
            {
                return false;
            }
        }

        private bool IsValidCodeGenModuleCandidate(ulong candidate)
        {
            if (!IsAlignedPointer(candidate) || !TryMapToReadableOffset(candidate, out _))
            {
                return false;
            }
            try
            {
                var module = MapVATR<Il2CppCodeGenModule>(candidate);
                if (module.methodPointerCount > MaxReasonableModuleMethodCount)
                {
                    return false;
                }
                var moduleName = ReadStringToNull(MapVATR(module.moduleName));
                return moduleName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                    || moduleName.Equals("__Generated", StringComparison.Ordinal);
            }
            catch
            {
                return false;
            }
        }

        private List<ulong> FindAllStringVirtualAddresses(string value)
        {
            var result = new List<ulong>();
            var bytes = Encoding.ASCII.GetBytes(value + '\0');
            Position = 0;
            var data = ReadBytes((int)Length);
            for (var i = 0; i <= data.Length - bytes.Length; i++)
            {
                var matched = true;
                for (var j = 0; j < bytes.Length; j++)
                {
                    if (data[i + j] != bytes[j])
                    {
                        matched = false;
                        break;
                    }
                }
                if (matched)
                {
                    var va = MapRTVA((ulong)i);
                    if (va != 0)
                    {
                        result.Add(va);
                    }
                }
            }
            return result;
        }

        private List<ulong> FindAllMappedWords(IEnumerable<ulong> targets)
        {
            var result = new List<ulong>();
            var targetSet = new HashSet<ulong>(targets.Where(x => x != 0));
            if (targetSet.Count == 0)
            {
                return result;
            }
            foreach (var section in GetReadableDataSections())
            {
                if (section.size < PointerSize)
                {
                    continue;
                }
                Position = section.offset;
                var words = ReadClassArray<ulong>((long)(section.size / PointerSize));
                for (var i = 0; i < words.Length; i++)
                {
                    if (targetSet.Contains(words[i]))
                    {
                        result.Add(section.addr + (ulong)i * PointerSize);
                    }
                }
            }
            return result;
        }

        private bool IsValidMetadataRegistrationCandidate(ulong candidate, int typeDefinitionsCount)
        {
            if (!IsAlignedPointer(candidate) || !TryMapToDataOffset(candidate, out _))
            {
                return false;
            }
            try
            {
                var registration = MapVATR<Il2CppMetadataRegistration>(candidate);
                if (registration.typesCount <= 0 ||
                    registration.typesCount > MaxReasonableRegistrationCount ||
                    registration.genericInstsCount < 0 ||
                    registration.genericInstsCount > MaxReasonableRegistrationCount ||
                    registration.methodSpecsCount < 0 ||
                    registration.methodSpecsCount > MaxReasonableRegistrationCount ||
                    registration.fieldOffsetsCount < 0 ||
                    registration.fieldOffsetsCount > MaxReasonableRegistrationCount)
                {
                    return false;
                }
                if (typeDefinitionsCount > 0 &&
                    (registration.typesCount < typeDefinitionsCount || registration.fieldOffsetsCount < typeDefinitionsCount))
                {
                    return false;
                }
                if (!IsPointerInDataVa(registration.types) ||
                    !IsPointerInDataVa(registration.fieldOffsets) ||
                    !IsPointerInDataVa(registration.methodSpecs))
                {
                    return false;
                }
                if (!IsValidTypePointerArray(registration.types, registration.typesCount))
                {
                    return false;
                }
                return registration.types != 0 &&
                       registration.genericMethodTable != 0 &&
                       registration.methodSpecs != 0 &&
                       registration.fieldOffsets != 0;
            }
            catch
            {
                return false;
            }
        }

        private bool IsValidTypePointerArray(ulong arrayPointer, long count)
        {
            if (!IsAlignedPointer(arrayPointer) || count <= 0 || count > MaxReasonableRegistrationCount)
            {
                return false;
            }
            try
            {
                var sampleCount = (ulong)Math.Min(count, 3);
                var typePointers = MapVATR<ulong>(arrayPointer, sampleCount);
                if (typePointers.Length == 0)
                {
                    return false;
                }
                foreach (var typePointer in typePointers)
                {
                    if (!IsValidIl2CppTypeCandidate(typePointer))
                    {
                        return false;
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private bool IsValidIl2CppTypeCandidate(ulong candidate)
        {
            if (!IsAlignedPointer(candidate) || !TryMapToDataOffset(candidate, out _))
            {
                return false;
            }
            try
            {
                var type = MapVATR<Il2CppType>(candidate);
                var typeEnum = (type.bits >> 16) & 0xff;
                return typeEnum > 0 && typeEnum <= 0xff;
            }
            catch
            {
                return false;
            }
        }

        private bool IsPointerInDataVa(ulong pointer)
        {
            return pointer != 0 && GetReadableDataSections().Any(x => pointer >= x.addr && pointer < x.addr + x.size);
        }

        private bool IsAlignedPointer(ulong value)
        {
            return value != 0 && (value % PointerSize) == 0;
        }

        private bool TryMapToReadableOffset(ulong addr, out ulong offset)
        {
            var section = sections.FirstOrDefault(x => addr >= x.addr && addr < x.addr + x.size && x.sectname != "__bss");
            if (section != null)
            {
                offset = addr - section.addr + section.offset;
                return true;
            }
            offset = 0;
            return false;
        }

        private bool TryMapToDataOffset(ulong addr, out ulong offset)
        {
            var section = GetReadableDataSections().FirstOrDefault(x => addr >= x.addr && addr < x.addr + x.size);
            if (section != null)
            {
                offset = addr - section.addr + section.offset;
                return true;
            }
            offset = 0;
            return false;
        }

        private int GetReadableSectionSize(MachoSection64Bit section)
        {
            var available = (long)Math.Min(section.size, (ulong)Math.Max(0, Length - section.offset));
            if (available <= 0)
            {
                return 0;
            }
            if (available > int.MaxValue)
            {
                return int.MaxValue;
            }
            return (int)available;
        }

        private IEnumerable<MachoSection64Bit> GetReadableDataSections()
        {
            return sections.Where(x =>
                x.sectname == "__const" ||
                x.sectname == "__cstring" ||
                x.sectname == "__data" ||
                x.sectname == "__data_const" ||
                x.sectname == "__auth_ptr");
        }
    }
}
