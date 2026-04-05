using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using static Il2CppDumper.ElfConstants;

namespace Il2CppDumper
{
    public sealed class Elf64 : ElfBase
    {
        private Elf64_Ehdr elfHeader;
        private Elf64_Phdr[] programSegment;
        private Elf64_Dyn[] dynamicSection;
        private Elf64_Sym[] symbolTable;
        private Elf64_Shdr[] sectionTable;
        private Elf64_Phdr pt_dynamic;
        private readonly List<Elf64_Phdr> execList = new();
        private readonly List<Elf64_Phdr> dataList = new();
        private const int MaxMetadataFallbackCandidates = 24;
        private const int MaxCodeRegistrationCandidates = 12;
        private const long MaxReasonableRegistrationCount = 0x400000;
        private const long MaxReasonableModuleMethodCount = 0x200000;
        private int lastTypeDefinitionsCount;
        private int lastImageCount;
        private int lastMethodCount;

        public Elf64(Stream stream) : base(stream)
        {
            Load();
        }

        protected override void Load()
        {
            elfHeader = ReadClass<Elf64_Ehdr>(0);
            programSegment = ReadClassArray<Elf64_Phdr>(elfHeader.e_phoff, elfHeader.e_phnum);
            if (IsDumped) FixedProgramSegment();
            pt_dynamic = programSegment.First(x => x.p_type == PT_DYNAMIC);
            dynamicSection = ReadClassArray<Elf64_Dyn>(pt_dynamic.p_offset, pt_dynamic.p_filesz / 16L);
            if (IsDumped) FixedDynamicSection();
            ReadSymbol();
            if (!IsDumped)
            {
                RelocationProcessing();
                if (CheckProtection()) Console.WriteLine("ERROR: This file may be protected.");
            }
        }

        protected override bool CheckSection()
        {
            try
            {
                var names = new List<string>();
                sectionTable = ReadClassArray<Elf64_Shdr>(elfHeader.e_shoff, elfHeader.e_shnum);
                var shstrndx = sectionTable[elfHeader.e_shstrndx].sh_offset;
                foreach (var section in sectionTable) names.Add(ReadStringToNull(shstrndx + section.sh_name));
                return names.Contains(".text");
            }
            catch { return false; }
        }

        public override ulong MapVATR(ulong addr)
        {
            var phdr = programSegment.First(x => addr >= x.p_vaddr && addr <= x.p_vaddr + x.p_memsz);
            return addr - phdr.p_vaddr + phdr.p_offset;
        }

        public override ulong MapRTVA(ulong addr)
        {
            var phdr = programSegment.FirstOrDefault(x => addr >= x.p_offset && addr <= x.p_offset + x.p_filesz);
            return phdr == null ? 0 : addr - phdr.p_offset + phdr.p_vaddr;
        }

        public override bool Search()
        {
            Console.WriteLine("Search: AArch64 pattern fallback");
            EnsureSectionLists();
            var codeCandidates = new List<ulong>();
            var metadataCandidates = new List<ulong>();
            foreach (var section in execList)
            {
                Position = section.p_offset;
                var bytes = ReadBytes((int)section.p_filesz);
                for (int i = 0; i < bytes.Length - 16; i += 4)
                {
                    if ((bytes[i + 3] & 0x9F) == 0x90 && (bytes[i + 7] & 0xFF) == 0x91 &&
                        (bytes[i + 11] & 0x9F) == 0x90 && (bytes[i + 15] & 0xFF) == 0x91)
                    {
                        var codeReg = DecodeAdrpAdd(bytes, i, i + 4, section.p_vaddr + (ulong)i);
                        var metaReg = DecodeAdrpAdd(bytes, i + 8, i + 12, section.p_vaddr + (ulong)i + 8);
                        if (IsValidCodeRegistrationCandidate(codeReg) && !codeCandidates.Contains(codeReg))
                        {
                            codeCandidates.Add(codeReg);
                            if (codeCandidates.Count > MaxCodeRegistrationCandidates)
                            {
                                codeCandidates.RemoveAt(codeCandidates.Count - 1);
                            }
                        }
                        if (IsValidMetadataRegistrationCandidate(metaReg, lastTypeDefinitionsCount) && !metadataCandidates.Contains(metaReg))
                        {
                            metadataCandidates.Add(metaReg);
                            if (metadataCandidates.Count > MaxMetadataFallbackCandidates)
                            {
                                metadataCandidates.RemoveAt(metadataCandidates.Count - 1);
                            }
                        }
                        if (codeCandidates.Contains(codeReg) && metadataCandidates.Contains(metaReg) && TryAutoPlusInit(codeReg, metaReg))
                        {
                            return true;
                        }
                    }
                }
            }

            if (metadataCandidates.Count == 0)
            {
                metadataCandidates.AddRange(CollectMetadataRegistrationCandidates(lastTypeDefinitionsCount));
            }
            if (codeCandidates.Count == 0)
            {
                foreach (var metadataCandidate in metadataCandidates)
                {
                    foreach (var codeCandidate in CollectCodeRegistrationCandidatesForMetadata(metadataCandidate))
                    {
                        if (!codeCandidates.Contains(codeCandidate))
                        {
                            codeCandidates.Add(codeCandidate);
                            if (codeCandidates.Count >= MaxCodeRegistrationCandidates)
                            {
                                break;
                            }
                        }
                    }
                    if (codeCandidates.Count >= MaxCodeRegistrationCandidates)
                    {
                        break;
                    }
                }
            }
            if (codeCandidates.Count == 0)
            {
                codeCandidates.AddRange(CollectCodeRegistrationCandidates(lastImageCount));
            }

            Console.WriteLine($"Search: code candidate count={codeCandidates.Count}, metadata candidate count={metadataCandidates.Count}");

            foreach (var codeCandidate in codeCandidates)
            {
                foreach (var metadataCandidate in metadataCandidates)
                {
                    if (TryAutoPlusInit(codeCandidate, metadataCandidate))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private ulong DecodeAdrpAdd(byte[] bytes, int adrpIdx, int addIdx, ulong va)
        {
            uint adrp = BitConverter.ToUInt32(bytes, adrpIdx);
            uint add = BitConverter.ToUInt32(bytes, addIdx);
            long imm = (((long)(adrp >> 5) & 0x7FFFF) << 2) | ((adrp >> 29) & 0x3);
            if ((adrp & 0x800000) != 0) imm |= -0x200000;
            ulong baseAddr = (va & 0xFFFFFFFFFFFFF000L) + (ulong)(imm << 12);
            return baseAddr + ((add >> 10) & 0xFFF);
        }

        public override bool PlusSearch(int methodCount, int typeDefinitionsCount, int imageCount)
        {
            lastMethodCount = methodCount;
            lastTypeDefinitionsCount = typeDefinitionsCount;
            lastImageCount = imageCount;
            var sw = Stopwatch.StartNew();
            Console.WriteLine("PlusSearch: primary section-helper path");
            var sectionHelper = GetSectionHelper(methodCount, typeDefinitionsCount, imageCount);
            if (TryAutoPlusInit(sectionHelper.FindCodeRegistration(), sectionHelper.FindMetadataRegistration()))
            {
                Console.WriteLine($"PlusSearch: primary section-helper path succeeded in {sw.ElapsedMilliseconds} ms");
                return true;
            }
            Console.WriteLine($"PlusSearch: primary section-helper path failed in {sw.ElapsedMilliseconds} ms");
            return SearchMetadataRegistrationFallback(typeDefinitionsCount);
        }

        public override bool SymbolSearch()
        {
            ulong cr = 0, mr = 0;
            try
            {
                ulong ds = MapVATR(dynamicSection.First(x => x.d_tag == DT_STRTAB).d_un);
                foreach (var symbol in symbolTable)
                {
                    var name = ReadStringToNull(ds + symbol.st_name);
                    if (name == "g_CodeRegistration") cr = symbol.st_value;
                    else if (name == "g_MetadataRegistration") mr = symbol.st_value;
                }
            } catch { }
            if (cr > 0 && mr > 0) { Console.WriteLine($"Detected Symbol ! Code: {cr:X}, Meta: {mr:X}"); Init(cr, mr); return true; }
            return false;
        }

        private void ReadSymbol()
        {
            try
            {
                var sc = 0u;
                var hash = dynamicSection.FirstOrDefault(x => x.d_tag == DT_HASH);
                if (hash != null)
                {
                    Position = MapVATR(hash.d_un); ReadUInt32(); sc = ReadUInt32();
                }
                else
                {
                    var ghash = dynamicSection.FirstOrDefault(x => x.d_tag == DT_GNU_HASH);
                    if (ghash != null) {
                        var addr = MapVATR(ghash.d_un);
                        Position = addr; var nbuckets = ReadUInt32(); var symoffset = ReadUInt32(); var bloom_size = ReadUInt32();
                        Position = addr + 16 + (8 * bloom_size);
                        var buckets = ReadClassArray<uint>(nbuckets); sc = buckets.Max();
                        if (sc < symoffset) sc = symoffset;
                        else {
                            Position = addr + 16 + (8 * bloom_size) + 4 * nbuckets + (sc - symoffset) * 4;
                            while (true) { if ((ReadUInt32() & 1) != 0) { sc++; break; } sc++; }
                        }
                    }
                }
                if (sc > 0) symbolTable = ReadClassArray<Elf64_Sym>(MapVATR(dynamicSection.First(x => x.d_tag == DT_SYMTAB).d_un), sc);
            } catch { }
        }

        private void RelocationProcessing()
        {
            Console.WriteLine("Applying relocations...");
            try
            {
                var relaOffset = MapVATR(dynamicSection.First(x => x.d_tag == DT_RELA).d_un);
                var relaTable = ReadClassArray<Elf64_Rela>(relaOffset, dynamicSection.First(x => x.d_tag == DT_RELASZ).d_un / 24L);
                foreach (var rela in relaTable)
                {
                    var type = rela.r_info & 0xffffffff;
                    var sym = rela.r_info >> 32;
                    if (type == R_AARCH64_ABS64 && elfHeader.e_machine == EM_AARCH64) { Position = MapVATR(rela.r_offset); Write(symbolTable[sym].st_value + rela.r_addend); }
                    else if (type == R_AARCH64_RELATIVE && elfHeader.e_machine == EM_AARCH64) { Position = MapVATR(rela.r_offset); Write(rela.r_addend); }
                }
            } catch { }
        }

        private bool CheckProtection()
        {
            try {
                if (dynamicSection.Any(x => x.d_tag == DT_INIT)) return true;
                ulong ds = MapVATR(dynamicSection.First(x => x.d_tag == DT_STRTAB).d_un);
                if (symbolTable != null && symbolTable.Any(s => ReadStringToNull(ds + s.st_name) == "JNI_OnLoad")) return true;
            } catch { }
            return false;
        }

        public override ulong GetRVA(ulong pointer) => IsDumped ? pointer - ImageBase : pointer;

        private void FixedProgramSegment()
        {
            for (uint i = 0; i < programSegment.Length; i++)
            {
                Position = elfHeader.e_phoff + i * 56u + 8u;
                var phdr = programSegment[i]; phdr.p_offset = phdr.p_vaddr; Write(phdr.p_offset);
                phdr.p_vaddr += ImageBase; Write(phdr.p_vaddr); Position += 8;
                phdr.p_filesz = phdr.p_memsz; Write(phdr.p_filesz);
            }
        }

        private void FixedDynamicSection()
        {
            for (uint i = 0; i < dynamicSection.Length; i++)
            {
                Position = pt_dynamic.p_offset + i * 16 + 8;
                var dyn = dynamicSection[i];
                var tags = new long[] { DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_INIT, DT_FINI, DT_REL, DT_JMPREL, DT_INIT_ARRAY, DT_FINI_ARRAY };
                if (tags.Contains(dyn.d_tag)) { dyn.d_un += ImageBase; Write(dyn.d_un); }
            }
        }

        public override SectionHelper GetSectionHelper(int methodCount, int typeDefinitionsCount, int imageCount)
        {
            EnsureSectionLists();
            var sectionHelper = new SectionHelper(this, methodCount, typeDefinitionsCount, metadataUsagesCount, imageCount);
            sectionHelper.SetSection(SearchSectionType.Exec, execList.ToArray());
            sectionHelper.SetSection(SearchSectionType.Data, dataList.ToArray());
            sectionHelper.SetSection(SearchSectionType.Bss, dataList.ToArray());
            return sectionHelper;
        }

        protected override bool TryCreateFallbackCodeRegistration(out Il2CppCodeRegistration codeRegistration)
        {
            EnsureSectionLists();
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

        private void EnsureSectionLists()
        {
            if (execList.Count != 0 || dataList.Count != 0)
            {
                return;
            }
            foreach (var phdr in programSegment)
            {
                if (phdr.p_memsz == 0ul)
                {
                    continue;
                }
                if ((phdr.p_flags & 1) != 0)
                {
                    execList.Add(phdr);
                }
                else if ((phdr.p_flags & 6) != 0)
                {
                    dataList.Add(phdr);
                }
            }
        }

        private bool TryFindCodeGenModulesList(out ulong start, out ulong moduleCount)
        {
            if (TryFindTargetedCodeGenModulesList(out start, out moduleCount))
            {
                return true;
            }
            start = 0;
            moduleCount = 0;
            long bestScore = long.MinValue;
            foreach (var section in dataList)
            {
                var size = GetReadableSectionSize(section);
                if (size < (int)PointerSize * 4)
                {
                    continue;
                }
                ulong currentStart = 0;
                ulong currentCount = 0;
                for (var offset = 0; offset <= size - (int)PointerSize; offset += (int)PointerSize)
                {
                    var entry = section.p_vaddr + (ulong)offset;
                    if (TryReadCodeGenModuleEntry(entry))
                    {
                        if (currentCount == 0)
                        {
                            currentStart = entry;
                        }
                        currentCount++;
                    }
                    else if (currentCount != 0)
                    {
                        EvaluateCodeGenModuleRun(currentStart, currentCount, ref start, ref moduleCount, ref bestScore);
                        currentStart = 0;
                        currentCount = 0;
                    }
                }
                if (currentCount != 0)
                {
                    EvaluateCodeGenModuleRun(currentStart, currentCount, ref start, ref moduleCount, ref bestScore);
                }
            }
            return start != 0 && moduleCount != 0;
        }

        private bool TryFindTargetedCodeGenModulesList(out ulong start, out ulong moduleCount)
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

        private bool SearchMetadataRegistrationFallback(int typeDefinitionsCount)
        {
            var sw = Stopwatch.StartNew();
            var candidates = CollectMetadataRegistrationCandidates(typeDefinitionsCount);
            Console.WriteLine($"PlusSearch: Unity6 fallback candidate count={candidates.Count}");
            foreach (var candidate in candidates)
            {
                if (TryAutoPlusInit(0, candidate))
                {
                    Console.WriteLine($"PlusSearch: Unity6 fallback succeeded in {sw.ElapsedMilliseconds} ms");
                    return true;
                }
            }
            Console.WriteLine($"PlusSearch: Unity6 fallback failed in {sw.ElapsedMilliseconds} ms");
            return false;
        }

        private List<ulong> CollectMetadataRegistrationCandidates(int typeDefinitionsCount)
        {
            EnsureSectionLists();
            var candidates = new List<ulong>();
            foreach (var section in dataList)
            {
                var size = GetReadableSectionSize(section);
                if (size < (int)PointerSize * 12)
                {
                    continue;
                }
                Position = section.p_offset;
                var pointers = ReadClassArray<ulong>(size / 8);
                for (int i = 10; i < pointers.Length - 2; i++)
                {
                    if ((long)pointers[i] != typeDefinitionsCount)
                    {
                        continue;
                    }
                    var candidate = section.p_vaddr + (ulong)i * PointerSize - PointerSize * 10;
                    if (!IsAlignedPointer(candidate) || !TryMapToDataOffset(candidate, out _) || candidates.Contains(candidate) ||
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
            foreach (var candidate in StructuredMetadataRegistrationScan(typeDefinitionsCount))
            {
                if (!candidates.Contains(candidate))
                {
                    candidates.Add(candidate);
                    if (candidates.Count >= MaxMetadataFallbackCandidates)
                    {
                        break;
                    }
                }
            }
            return candidates;
        }

        private List<ulong> CollectCodeRegistrationCandidates(int imageCount)
        {
            EnsureSectionLists();
            var candidates = new List<ulong>();
            var codeGenModulesCountOffsets = GetCodeRegistrationCodeGenModulesCountOffsets();
            foreach (var section in dataList)
            {
                var size = GetReadableSectionSize(section);
                if (size < (int)PointerSize * 10)
                {
                    continue;
                }
                Position = section.p_offset;
                var pointers = ReadClassArray<ulong>(size / 8);
                for (int i = 0; i < pointers.Length; i++)
                {
                    if ((long)pointers[i] != imageCount)
                    {
                        continue;
                    }
                    foreach (var codeGenModulesCountOffset in codeGenModulesCountOffsets)
                    {
                        var candidate = section.p_vaddr + (ulong)i * PointerSize - codeGenModulesCountOffset;
                        if (!IsAlignedPointer(candidate) || !TryMapToDataOffset(candidate, out _) || candidates.Contains(candidate) ||
                            !IsValidCodeRegistrationCandidate(candidate))
                        {
                            continue;
                        }
                        candidates.Add(candidate);
                        if (candidates.Count >= MaxCodeRegistrationCandidates)
                        {
                            return candidates;
                        }
                    }
                }
            }
            foreach (var candidate in StructuredCodeRegistrationScan(imageCount))
            {
                if (!candidates.Contains(candidate))
                {
                    candidates.Add(candidate);
                    if (candidates.Count >= MaxCodeRegistrationCandidates)
                    {
                        break;
                    }
                }
            }
            return candidates;
        }

        private List<ulong> CollectCodeRegistrationCandidatesForMetadata(ulong metadataRegistration)
        {
            EnsureSectionLists();
            var candidates = new List<ulong>();
            foreach (var section in dataList)
            {
                Position = section.p_offset;
                var pointers = ReadClassArray<ulong>(GetReadableSectionSize(section) / 8);
                for (int i = 0; i < pointers.Length - 1; i++)
                {
                    if (pointers[i] != metadataRegistration)
                    {
                        continue;
                    }
                    var codeRegistration = pointers[i + 1];
                    if (!IsAlignedPointer(codeRegistration) || !TryMapToDataOffset(codeRegistration, out _) || candidates.Contains(codeRegistration) ||
                        !IsValidCodeRegistrationCandidate(codeRegistration))
                    {
                        continue;
                    }
                    candidates.Add(codeRegistration);
                    if (candidates.Count >= MaxCodeRegistrationCandidates)
                    {
                        return candidates;
                    }
                }
            }
            return candidates;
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

        private bool IsValidCodeRegistrationCandidate(ulong candidate)
        {
            if (!IsAlignedPointer(candidate) || !TryMapToDataOffset(candidate, out _))
            {
                return false;
            }
            try
            {
                var registration = MapVATR<Il2CppCodeRegistration>(candidate);
                return registration.genericMethodPointersCount > 0 &&
                       registration.invokerPointersCount > 0 &&
                       registration.codeGenModulesCount > 0 &&
                       registration.genericMethodPointersCount < MaxReasonableRegistrationCount &&
                       registration.invokerPointersCount < MaxReasonableRegistrationCount &&
                       registration.codeGenModulesCount < MaxReasonableRegistrationCount &&
                       (lastImageCount <= 0 || Math.Abs((long)registration.codeGenModulesCount - lastImageCount) <= 4) &&
                       IsValidModulePointerArray(registration.codeGenModules, registration.codeGenModulesCount);
            }
            catch
            {
                return false;
            }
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
                if (typeDefinitionsCount > 0)
                {
                    if (registration.typesCount < typeDefinitionsCount || registration.fieldOffsetsCount < typeDefinitionsCount)
                    {
                        return false;
                    }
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

        private bool TryMapToDataOffset(ulong candidate, out ulong offset)
        {
            offset = 0;
            try
            {
                var mappedOffset = MapVATR(candidate);
                offset = mappedOffset;
                return dataList.Any(x =>
                {
                    var readableSize = (ulong)GetReadableSectionSize(x);
                    return readableSize > 0 && mappedOffset >= x.p_offset && mappedOffset < x.p_offset + readableSize;
                });
            }
            catch
            {
                return false;
            }
        }

        private bool TryMapToReadableOffset(ulong candidate, out ulong offset)
        {
            offset = 0;
            try
            {
                var mappedOffset = MapVATR(candidate);
                offset = mappedOffset;
                return programSegment.Any(x =>
                {
                    if (x.p_type != PT_LOAD)
                    {
                        return false;
                    }
                    var readableSize = (ulong)GetReadableSectionSize(x);
                    return readableSize > 0 && mappedOffset >= x.p_offset && mappedOffset < x.p_offset + readableSize;
                });
            }
            catch
            {
                return false;
            }
        }

        private int GetReadableSectionSize(Elf64_Phdr section)
        {
            var maxReadable = Length > section.p_offset ? Length - section.p_offset : 0;
            if (maxReadable == 0)
            {
                return 0;
            }
            return (int)Math.Min(section.p_memsz, maxReadable);
        }

        private IEnumerable<ulong> StructuredCodeRegistrationScan(int imageCount)
        {
            var remaining = MaxCodeRegistrationCandidates;
            foreach (var section in dataList)
            {
                var size = GetReadableSectionSize(section);
                if (size < 0x90)
                {
                    continue;
                }
                for (var offset = 0; offset <= size - 0x90; offset += (int)PointerSize)
                {
                    var candidate = section.p_vaddr + (ulong)offset;
                    if (!IsValidCodeRegistrationCandidate(candidate))
                    {
                        continue;
                    }
                    var registration = MapVATR<Il2CppCodeRegistration>(candidate);
                    if (imageCount > 0 && Math.Abs((long)registration.codeGenModulesCount - imageCount) > 4)
                    {
                        continue;
                    }
                    yield return candidate;
                    if (--remaining <= 0)
                    {
                        yield break;
                    }
                }
            }
        }

        private IEnumerable<ulong> StructuredMetadataRegistrationScan(int typeDefinitionsCount)
        {
            var remaining = MaxMetadataFallbackCandidates;
            foreach (var section in dataList)
            {
                var size = GetReadableSectionSize(section);
                if (size < 0x80)
                {
                    continue;
                }
                for (var offset = 0; offset <= size - 0x80; offset += (int)PointerSize)
                {
                    var candidate = section.p_vaddr + (ulong)offset;
                    if (!IsValidMetadataRegistrationCandidate(candidate, typeDefinitionsCount))
                    {
                        continue;
                    }
                    yield return candidate;
                    if (--remaining <= 0)
                    {
                        yield break;
                    }
                }
            }
        }

        private bool IsValidModulePointerArray(ulong arrayPointer, ulong count)
        {
            if (!IsAlignedPointer(arrayPointer) || count == 0 || count > MaxReasonableRegistrationCount)
            {
                return false;
            }
            try
            {
                var sampleCount = (ulong)Math.Min((long)count, 3);
                var modulePointers = MapVATR<ulong>(arrayPointer, sampleCount);
                if (modulePointers.Length == 0)
                {
                    return false;
                }
                foreach (var modulePointer in modulePointers)
                {
                    if (!IsValidCodeGenModuleCandidate(modulePointer))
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

        private bool TryReadCodeGenModuleEntry(ulong entryPointer)
        {
            if (!TryMapToDataOffset(entryPointer, out var offset))
            {
                return false;
            }
            try
            {
                Position = offset;
                var modulePointer = ReadUInt64();
                return IsValidCodeGenModuleCandidate(modulePointer);
            }
            catch
            {
                return false;
            }
        }

        private List<ulong> FindAllStringVirtualAddresses(string value)
        {
            var result = new List<ulong>();
            var bytes = System.Text.Encoding.ASCII.GetBytes(value + '\0');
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
            foreach (var section in programSegment.Where(x => x.p_type == PT_LOAD))
            {
                var size = GetReadableSectionSize(section);
                if (size < (int)PointerSize)
                {
                    continue;
                }
                Position = section.p_offset;
                var words = ReadClassArray<ulong>(size / 8);
                for (var i = 0; i < words.Length; i++)
                {
                    if (targetSet.Contains(words[i]))
                    {
                        result.Add(section.p_vaddr + (ulong)i * PointerSize);
                    }
                }
            }
            return result;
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
                var moduleNamePtr = MapVATR(module.moduleName);
                var moduleName = ReadStringToNull(moduleNamePtr);
                return moduleName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                    || moduleName.Equals("__Generated", StringComparison.Ordinal);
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
            return pointer != 0 && dataList.Any(x => pointer >= x.p_vaddr && pointer < x.p_vaddr + x.p_memsz);
        }

        private bool IsAlignedPointer(ulong value)
        {
            return value != 0 && (value % PointerSize) == 0;
        }

        private ulong[] GetCodeRegistrationCodeGenModulesCountOffsets()
        {
            if (Version >= 29.1)
            {
                return new[]
                {
                    PointerSize * 15,
                    PointerSize * 14,
                    PointerSize * 13,
                    PointerSize * 12,
                    PointerSize * 11
                };
            }
            if (Version >= 27.1)
            {
                return new[]
                {
                    PointerSize * 13,
                    PointerSize * 12,
                    PointerSize * 11,
                    PointerSize * 10
                };
            }
            if (Version >= 24.3)
            {
                return new[]
                {
                    PointerSize * 11,
                    PointerSize * 10,
                    PointerSize * 9
                };
            }
            return new[] { PointerSize * 9 };
        }
    }
}
