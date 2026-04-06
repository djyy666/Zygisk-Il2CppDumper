using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;

namespace Il2CppDumper
{
    public sealed class Metadata : BinaryStream
    {
        public Il2CppGlobalMetadataHeader header;
        public Il2CppImageDefinition[] imageDefs;
        public Il2CppAssemblyDefinition[] assemblyDefs;
        public Il2CppTypeDefinition[] typeDefs;
        public Il2CppMethodDefinition[] methodDefs;
        public Il2CppParameterDefinition[] parameterDefs;
        public Il2CppFieldDefinition[] fieldDefs;
        private readonly Dictionary<int, Il2CppFieldDefaultValue> fieldDefaultValuesDic;
        private readonly Dictionary<int, Il2CppParameterDefaultValue> parameterDefaultValuesDic;
        public Il2CppPropertyDefinition[] propertyDefs;
        public Il2CppCustomAttributeTypeRange[] attributeTypeRanges;
        public Il2CppCustomAttributeDataRange[] attributeDataRanges;
        private readonly Dictionary<Il2CppImageDefinition, Dictionary<uint, int>> attributeTypeRangesDic;
        public Il2CppStringLiteral[] stringLiterals;
        private readonly Il2CppMetadataUsageList[] metadataUsageLists;
        private readonly Il2CppMetadataUsagePair[] metadataUsagePairs;
        public int[] attributeTypes;
        public int[] interfaceIndices;
        public int[] managedTypeIndices;
        public Dictionary<Il2CppMetadataUsage, SortedDictionary<uint, uint>> metadataUsageDic;
        public long metadataUsagesCount;
        public int[] nestedTypeIndices;
        public Il2CppEventDefinition[] eventDefs;
        public Il2CppGenericContainer[] genericContainers;
        public Il2CppFieldRef[] fieldRefs;
        public Il2CppGenericParameter[] genericParameters;
        public int[] constraintIndices;
        public uint[] vtableMethods;
        public Il2CppRGCTXDefinition[] rgctxEntries;

        private readonly Dictionary<uint, string> stringCache = new();
        private readonly (uint offset, int size, int count)[] sectionTriplets = new (uint offset, int size, int count)[31];
        private readonly int typeIndexSize = 4;
        private readonly int typeDefinitionIndexSize = 4;
        private readonly int genericContainerIndexSize = 4;
        private readonly int parameterDefinitionIndexSize = 4;

        public Metadata(Stream stream) : base(stream)
        {
            var sanity = ReadUInt32();
            if (sanity != 0xFAB11BAF)
            {
                throw new InvalidDataException("ERROR: Metadata file supplied is not valid metadata file.");
            }
            var version = ReadInt32();
            if (version < 0 || version > 1000)
            {
                throw new InvalidDataException("ERROR: Metadata file supplied is not valid metadata file.");
            }
            if (version < 16 || version > 39)
            {
                throw new NotSupportedException($"ERROR: Metadata file supplied is not a supported version[{version}].");
            }
            Version = version;
            if (Version >= 39)
            {
                header = new Il2CppGlobalMetadataHeader();
                header.sanity = sanity;
                header.version = version;
                
                Position = 0;
                var h = new uint[128];
                int readCount = 0;
                while (Position < Length && readCount < h.Length)
                {
                    h[readCount++] = ReadUInt32();
                }

                (uint offset, int size, int count) GetTriplet(int i)
                {
                    int baseIdx = 2 + (i * 3);
                    if (baseIdx + 2 < readCount)
                        return (h[baseIdx], (int)h[baseIdx + 1], (int)h[baseIdx + 2]);
                    return (0, 0, 0);
                }

                var t0 = GetTriplet(0); header.stringLiteralOffset = t0.offset; header.stringLiteralSize = t0.size;
                var t1 = GetTriplet(1); header.stringLiteralDataOffset = t1.offset; header.stringLiteralDataSize = t1.size;
                var t2 = GetTriplet(2); header.stringOffset = t2.offset; header.stringSize = t2.size;
                var t3 = GetTriplet(3); header.eventsOffset = t3.offset; header.eventsSize = t3.size;
                var t4 = GetTriplet(4); header.propertiesOffset = t4.offset; header.propertiesSize = t4.size;
                var t5 = GetTriplet(5); header.methodsOffset = t5.offset; header.methodsSize = t5.size;
                var t6 = GetTriplet(6); header.parameterDefaultValuesOffset = t6.offset; header.parameterDefaultValuesSize = t6.size;
                var t7 = GetTriplet(7); header.fieldDefaultValuesOffset = t7.offset; header.fieldDefaultValuesSize = t7.size;
                var t8 = GetTriplet(8); header.fieldAndParameterDefaultValueDataOffset = t8.offset; header.fieldAndParameterDefaultValueDataSize = t8.size;
                var t9 = GetTriplet(9); header.fieldMarshaledSizesOffset = t9.offset; header.fieldMarshaledSizesSize = t9.size;
                var t10 = GetTriplet(10); header.parametersOffset = t10.offset; header.parametersSize = t10.size;
                var t11 = GetTriplet(11); header.fieldsOffset = t11.offset; header.fieldsSize = t11.size;
                var t12 = GetTriplet(12); header.genericParametersOffset = t12.offset; header.genericParametersSize = t12.size;
                var t13 = GetTriplet(13); header.genericParameterConstraintsOffset = t13.offset; header.genericParameterConstraintsSize = t13.size;
                var t14 = GetTriplet(14); header.genericContainersOffset = t14.offset; header.genericContainersSize = t14.size;
                var t15 = GetTriplet(15); header.nestedTypesOffset = t15.offset; header.nestedTypesSize = t15.size;
                var t16 = GetTriplet(16); header.interfacesOffset = t16.offset; header.interfacesSize = t16.size;
                var t17 = GetTriplet(17); header.vtableMethodsOffset = t17.offset; header.vtableMethodsSize = t17.size;
                var t18 = GetTriplet(18); header.interfaceOffsetsOffset = (int)t18.offset; header.interfaceOffsetsSize = t18.size;
                var t19 = GetTriplet(19); header.typeDefinitionsOffset = t19.offset; header.typeDefinitionsSize = t19.size;
                var t20 = GetTriplet(20); header.imagesOffset = t20.offset; header.imagesSize = t20.size;
                var t21 = GetTriplet(21); header.assembliesOffset = t21.offset; header.assembliesSize = t21.size;
                var t22 = GetTriplet(22); header.fieldRefsOffset = t22.offset; header.fieldRefsSize = t22.size;
                var t23 = GetTriplet(23); header.referencedAssembliesOffset = (int)t23.offset; header.referencedAssembliesSize = t23.size;
                var t24 = GetTriplet(24); header.attributeDataOffset = t24.offset; header.attributeDataSize = t24.size;
                var t25 = GetTriplet(25); header.attributeDataRangeOffset = t25.offset; header.attributeDataRangeSize = t25.size;
                var t26 = GetTriplet(26); header.unresolvedVirtualCallParameterTypesOffset = (int)t26.offset; header.unresolvedVirtualCallParameterTypesSize = t26.size;
                var t27 = GetTriplet(27); header.unresolvedVirtualCallParameterRangesOffset = (int)t27.offset; header.unresolvedVirtualCallParameterRangesSize = t27.size;
                var t28 = GetTriplet(28); header.windowsRuntimeTypeNamesOffset = (int)t28.offset; header.windowsRuntimeTypeNamesSize = t28.size;
                var t29 = GetTriplet(29); header.managedTypeIndicesOffset = (int)t29.offset; header.managedTypeIndicesSize = t29.size;
                var t30 = GetTriplet(30); header.exportedTypeDefinitionsOffset = (int)t30.offset; header.exportedTypeDefinitionsSize = t30.size;
                for (var i = 0; i < sectionTriplets.Length; i++)
                {
                    sectionTriplets[i] = GetTriplet(i);
                }
                typeDefinitionIndexSize = GetIndexWidth(sectionTriplets[19].count);
                genericContainerIndexSize = GetIndexWidth(sectionTriplets[14].count);
                parameterDefinitionIndexSize = GetIndexWidth(sectionTriplets[10].count);
                var interfaceOffsetBytes = sectionTriplets[18].count != 0 ? sectionTriplets[18].size / sectionTriplets[18].count : 8;
                typeIndexSize = Math.Max(1, interfaceOffsetBytes - sizeof(int));
            }
            else if (Version == 31)
            {
                header = ReadHeaderV31(sanity, version);
            }
            else
            {
                header = ReadClass<Il2CppGlobalMetadataHeader>(0);
            }

            imageDefs = Version >= 39 ? ReadImageDefinitionsV39() : ReadMetadataClassArray<Il2CppImageDefinition>(header.imagesOffset, header.imagesSize);
            assemblyDefs = Version >= 39 ? ReadAssemblyDefinitionsV39() : ReadMetadataClassArray<Il2CppAssemblyDefinition>(header.assembliesOffset, header.assembliesSize);
            typeDefs = Version >= 39 ? ReadTypeDefinitionsV39() : ReadMetadataClassArray<Il2CppTypeDefinition>(header.typeDefinitionsOffset, header.typeDefinitionsSize);
            foreach (var typeDef in typeDefs) typeDef.Version = Version;
            
            methodDefs = Version >= 39 ? ReadMethodDefinitionsV39() : ReadMetadataClassArray<Il2CppMethodDefinition>(header.methodsOffset, header.methodsSize);
            parameterDefs = Version >= 39 ? ReadParameterDefinitionsV39() : ReadMetadataClassArray<Il2CppParameterDefinition>(header.parametersOffset, header.parametersSize);
            fieldDefs = Version >= 39 ? ReadFieldDefinitionsV39() : ReadMetadataClassArray<Il2CppFieldDefinition>(header.fieldsOffset, header.fieldsSize);
            var fieldDefaultValues = ReadMetadataClassArray<Il2CppFieldDefaultValue>(header.fieldDefaultValuesOffset, header.fieldDefaultValuesSize);
            var parameterDefaultValues = ReadMetadataClassArray<Il2CppParameterDefaultValue>(header.parameterDefaultValuesOffset, header.parameterDefaultValuesSize);
            
            fieldDefaultValuesDic = new Dictionary<int, Il2CppFieldDefaultValue>();
            foreach (var item in fieldDefaultValues)
            {
                var index = Version >= 39 ? item.fieldIndex_v39 : item.fieldIndex;
                if (index != -1) fieldDefaultValuesDic.TryAdd(index, item);
            }

            parameterDefaultValuesDic = new Dictionary<int, Il2CppParameterDefaultValue>();
            foreach (var item in parameterDefaultValues)
            {
                var index = Version >= 39 ? item.GetParameterIndex(Version) : item.parameterIndex;
                if (index != -1) parameterDefaultValuesDic.TryAdd(index, item);
            }

            propertyDefs = ReadMetadataClassArray<Il2CppPropertyDefinition>(header.propertiesOffset, header.propertiesSize);
            interfaceIndices = Version >= 39 ? ReadIndexArray(header.interfacesOffset, header.interfacesSize, typeIndexSize) : ReadClassArray<int>(header.interfacesOffset, header.interfacesSize / 4);
            nestedTypeIndices = ReadClassArray<int>(header.nestedTypesOffset, header.nestedTypesSize / 4);
            eventDefs = Version >= 39 ? ReadEventDefinitionsV39() : ReadMetadataClassArray<Il2CppEventDefinition>(header.eventsOffset, header.eventsSize);
            genericContainers = ReadMetadataClassArray<Il2CppGenericContainer>(header.genericContainersOffset, header.genericContainersSize);
            genericParameters = Version >= 39 ? ReadGenericParametersV39() : ReadMetadataClassArray<Il2CppGenericParameter>(header.genericParametersOffset, header.genericParametersSize);
            constraintIndices = Version >= 39 ? ReadIndexArray(header.genericParameterConstraintsOffset, header.genericParameterConstraintsSize, typeIndexSize) : ReadClassArray<int>(header.genericParameterConstraintsOffset, header.genericParameterConstraintsSize / 4);
            fieldRefs = Version >= 39 ? ReadFieldRefsV39() : ReadMetadataClassArray<Il2CppFieldRef>(header.fieldRefsOffset, header.fieldRefsSize);
            vtableMethods = ReadClassArray<uint>(header.vtableMethodsOffset, header.vtableMethodsSize / 4);
            stringLiterals = ReadMetadataClassArray<Il2CppStringLiteral>(header.stringLiteralOffset, header.stringLiteralSize);
        }

        private T[] ReadMetadataClassArray<T>(uint addr, int count) where T : new()
        {
            var size = SizeOf(typeof(T));
            if (size == 0) return Array.Empty<T>();
            var actualCount = count / size;
            if (actualCount < 0 || actualCount > 1000000) return Array.Empty<T>();
            return ReadClassArray<T>(addr, actualCount);
        }

        private Il2CppGlobalMetadataHeader ReadHeaderV31(uint sanity, int version)
        {
            Position = 0;
            var values = new uint[64];
            var readCount = 0;
            while (Position < Length && readCount < values.Length)
            {
                values[readCount++] = ReadUInt32();
            }

            (uint offset, int size) GetPair(int index)
            {
                var baseIndex = 2 + (index * 2);
                if (baseIndex + 1 < readCount)
                {
                    return (values[baseIndex], (int)values[baseIndex + 1]);
                }
                return (0, 0);
            }

            var result = new Il2CppGlobalMetadataHeader
            {
                sanity = sanity,
                version = version
            };

            var p0 = GetPair(0); result.stringLiteralOffset = p0.offset; result.stringLiteralSize = p0.size;
            var p1 = GetPair(1); result.stringLiteralDataOffset = p1.offset; result.stringLiteralDataSize = p1.size;
            var p2 = GetPair(2); result.stringOffset = p2.offset; result.stringSize = p2.size;
            var p3 = GetPair(3); result.eventsOffset = p3.offset; result.eventsSize = p3.size;
            var p4 = GetPair(4); result.propertiesOffset = p4.offset; result.propertiesSize = p4.size;
            var p5 = GetPair(5); result.methodsOffset = p5.offset; result.methodsSize = p5.size;
            var p6 = GetPair(6); result.parameterDefaultValuesOffset = p6.offset; result.parameterDefaultValuesSize = p6.size;
            var p7 = GetPair(7); result.fieldDefaultValuesOffset = p7.offset; result.fieldDefaultValuesSize = p7.size;
            var p8 = GetPair(8); result.fieldAndParameterDefaultValueDataOffset = p8.offset; result.fieldAndParameterDefaultValueDataSize = p8.size;
            var p9 = GetPair(9); result.fieldMarshaledSizesOffset = p9.offset; result.fieldMarshaledSizesSize = p9.size;
            var p10 = GetPair(10); result.parametersOffset = p10.offset; result.parametersSize = p10.size;
            var p11 = GetPair(11); result.fieldsOffset = p11.offset; result.fieldsSize = p11.size;
            var p12 = GetPair(12); result.genericParametersOffset = p12.offset; result.genericParametersSize = p12.size;
            var p13 = GetPair(13); result.genericParameterConstraintsOffset = p13.offset; result.genericParameterConstraintsSize = p13.size;
            var p14 = GetPair(14); result.genericContainersOffset = p14.offset; result.genericContainersSize = p14.size;
            var p15 = GetPair(15); result.nestedTypesOffset = p15.offset; result.nestedTypesSize = p15.size;
            var p16 = GetPair(16); result.interfacesOffset = p16.offset; result.interfacesSize = p16.size;
            var p17 = GetPair(17); result.vtableMethodsOffset = p17.offset; result.vtableMethodsSize = p17.size;
            var p18 = GetPair(18); result.interfaceOffsetsOffset = (int)p18.offset; result.interfaceOffsetsSize = p18.size;
            var p19 = GetPair(19); result.typeDefinitionsOffset = p19.offset; result.typeDefinitionsSize = p19.size;
            var p20 = GetPair(20); result.imagesOffset = p20.offset; result.imagesSize = p20.size;
            var p21 = GetPair(21); result.assembliesOffset = p21.offset; result.assembliesSize = p21.size;
            var p22 = GetPair(22); result.fieldRefsOffset = p22.offset; result.fieldRefsSize = p22.size;
            var p23 = GetPair(23); result.referencedAssembliesOffset = (int)p23.offset; result.referencedAssembliesSize = p23.size;
            var p24 = GetPair(24); result.attributeDataOffset = p24.offset; result.attributeDataSize = p24.size;
            var p25 = GetPair(25); result.attributeDataRangeOffset = p25.offset; result.attributeDataRangeSize = p25.size;
            var p26 = GetPair(26); result.unresolvedVirtualCallParameterTypesOffset = (int)p26.offset; result.unresolvedVirtualCallParameterTypesSize = p26.size;
            var p27 = GetPair(27); result.unresolvedVirtualCallParameterRangesOffset = (int)p27.offset; result.unresolvedVirtualCallParameterRangesSize = p27.size;
            var p28 = GetPair(28); result.windowsRuntimeTypeNamesOffset = (int)p28.offset; result.windowsRuntimeTypeNamesSize = p28.size;
            var p29 = GetPair(29); result.managedTypeIndicesOffset = (int)p29.offset; result.managedTypeIndicesSize = p29.size;
            var p30 = GetPair(30); result.exportedTypeDefinitionsOffset = (int)p30.offset; result.exportedTypeDefinitionsSize = p30.size;

            result.rgctxEntriesOffset = 0;
            result.rgctxEntriesCount = 0;
            result.metadataUsageListsOffset = 0;
            result.metadataUsageListsCount = 0;
            result.metadataUsagePairsOffset = 0;
            result.metadataUsagePairsCount = 0;
            result.attributesInfoOffset = 0;
            result.attributesInfoCount = 0;
            result.attributeTypesOffset = 0;
            result.attributeTypesCount = 0;

            return result;
        }

        public bool GetFieldDefaultValueFromIndex(int index, out Il2CppFieldDefaultValue value) => fieldDefaultValuesDic.TryGetValue(index, out value);
        public bool GetParameterDefaultValueFromIndex(int index, out Il2CppParameterDefaultValue value) => parameterDefaultValuesDic.TryGetValue(index, out value);
        public uint GetDefaultValueFromIndex(int index) => (uint)(header.fieldAndParameterDefaultValueDataOffset + index);

        public string GetStringFromIndex(uint index)
        {
            if (!stringCache.TryGetValue(index, out var result))
            {
                var addr = (ulong)header.stringOffset + index;
                if (addr >= Length)
                {
                    result = string.Empty;
                }
                else
                {
                    try
                    {
                        result = ReadStringToNull(addr);
                    }
                    catch
                    {
                        result = string.Empty;
                    }
                }
                stringCache.Add(index, result);
            }
            return result;
        }

        public int GetCustomAttributeIndex(Il2CppImageDefinition imageDef, int customAttributeIndex, uint token) => -1;

        public string GetStringLiteralFromIndex(uint index)
        {
            var stringLiteral = stringLiterals[index];
            Position = (uint)(header.stringLiteralDataOffset + stringLiteral.dataIndex);
            if (Version >= 39)
            {
                int len;
                try
                {
                    len = ReadCompressedInt32();
                }
                catch
                {
                    return string.Empty;
                }
                if (len < 0 || Position + (ulong)len > Length)
                {
                    return string.Empty;
                }
                return Encoding.UTF8.GetString(ReadBytes(len));
            }
            return Encoding.UTF8.GetString(ReadBytes((int)stringLiteral.length));
        }

        public static uint GetEncodedIndexType(uint index) => (index & 0xE0000000) >> 29;

        public uint GetDecodedMethodIndex(uint index)
        {
            if (Version >= 27) return (index & 0x1FFFFFFEU) >> 1;
            return index & 0x1FFFFFFFU;
        }

        public int SizeOf(Type type)
        {
            var size = 0;
            foreach (var i in type.GetFields())
            {
                var attr = (VersionAttribute)Attribute.GetCustomAttribute(i, typeof(VersionAttribute));
                if (attr != null && (Version < attr.Min || Version > attr.Max)) continue;
                var fieldType = i.FieldType;
                if (fieldType.IsPrimitive) size += GetPrimitiveTypeSize(fieldType.Name);
                else if (fieldType.IsEnum) size += GetPrimitiveTypeSize(fieldType.GetField("value__").FieldType.Name);
                else if (fieldType.IsArray) size += i.GetCustomAttribute<ArrayLengthAttribute>().Length;
                else size += SizeOf(fieldType);
            }
            return size;

            static int GetPrimitiveTypeSize(string name) => name switch { "Int32" or "UInt32" => 4, "Int16" or "UInt16" => 2, "Byte" => 1, "Int64" or "UInt64" => 8, "Single" => 4, "Double" => 8, "Boolean" => 1, _ => 0 };
        }

        private static int GetIndexWidth(int elementCount)
        {
            return elementCount switch
            {
                <= byte.MaxValue => sizeof(byte),
                <= ushort.MaxValue => sizeof(ushort),
                _ => sizeof(int)
            };
        }

        private int ReadIndexValue(int width)
        {
            return width switch
            {
                1 => ReadByte() is byte v && v == byte.MaxValue ? -1 : v,
                2 => ReadUInt16() is ushort v && v == ushort.MaxValue ? -1 : v,
                4 => ReadInt32(),
                _ => throw new InvalidDataException($"Unsupported variable index width {width}.")
            };
        }

        private T[] ReadManualArray<T>(uint offset, int count, Func<T> readFunc)
        {
            Position = offset;
            var result = new T[count];
            for (var i = 0; i < count; i++)
            {
                result[i] = readFunc();
            }
            return result;
        }

        private Il2CppImageDefinition[] ReadImageDefinitionsV39()
        {
            return ReadManualArray(header.imagesOffset, sectionTriplets[20].count, () =>
            {
                var def = new Il2CppImageDefinition
                {
                    nameIndex = ReadUInt32(),
                    assemblyIndex = ReadInt32(),
                    typeStart = ReadIndexValue(typeDefinitionIndexSize),
                    typeCount = ReadUInt32(),
                    exportedTypeStart = ReadIndexValue(typeDefinitionIndexSize),
                    exportedTypeCount = ReadUInt32(),
                    entryPointIndex = ReadInt32(),
                    token = ReadUInt32(),
                    customAttributeStart = ReadInt32(),
                    customAttributeCount = ReadUInt32()
                };
                return def;
            });
        }

        private Il2CppAssemblyDefinition[] ReadAssemblyDefinitionsV39()
        {
            return ReadManualArray(header.assembliesOffset, sectionTriplets[21].count, () =>
            {
                var def = new Il2CppAssemblyDefinition
                {
                    imageIndex = ReadInt32(),
                    token = ReadUInt32(),
                    referencedAssemblyStart = 0,
                    referencedAssemblyCount = 0,
                    aname = new Il2CppAssemblyNameDefinition()
                };
                ReadUInt32();
                def.referencedAssemblyStart = ReadInt32();
                def.referencedAssemblyCount = ReadInt32();
                def.aname = new Il2CppAssemblyNameDefinition
                {
                    nameIndex = ReadUInt32(),
                    cultureIndex = ReadUInt32(),
                    publicKeyIndex = ReadUInt32(),
                    hash_alg = ReadUInt32(),
                    hash_len = ReadInt32(),
                    flags = ReadUInt32(),
                    major = ReadInt32(),
                    minor = ReadInt32(),
                    build = ReadInt32(),
                    revision = ReadInt32(),
                    public_key_token = ReadBytes(8)
                };
                return def;
            });
        }

        private Il2CppTypeDefinition[] ReadTypeDefinitionsV39()
        {
            return ReadManualArray(header.typeDefinitionsOffset, sectionTriplets[19].count, () =>
            {
                var def = new Il2CppTypeDefinition
                {
                    nameIndex = ReadUInt32(),
                    namespaceIndex = ReadUInt32(),
                    byvalTypeIndex = ReadIndexValue(typeIndexSize),
                    declaringTypeIndex = ReadIndexValue(typeIndexSize),
                    parentIndex = ReadIndexValue(typeIndexSize),
                    genericContainerIndex = ReadIndexValue(genericContainerIndexSize),
                    flags = ReadUInt32(),
                    fieldStart = ReadInt32(),
                    methodStart = ReadInt32(),
                    eventStart = ReadInt32(),
                    propertyStart = ReadInt32(),
                    nestedTypesStart = ReadInt32(),
                    interfacesStart = ReadInt32(),
                    vtableStart = ReadInt32(),
                    interfaceOffsetsStart = ReadInt32(),
                    method_count = ReadUInt16(),
                    property_count = ReadUInt16(),
                    field_count = ReadUInt16(),
                    event_count = ReadUInt16(),
                    nested_type_count = ReadUInt16(),
                    vtable_count = ReadUInt16(),
                    interfaces_count = ReadUInt16(),
                    interface_offsets_count = ReadUInt16(),
                    bitfield = ReadUInt32(),
                    token = ReadUInt32()
                };
                return def;
            });
        }

        private Il2CppMethodDefinition[] ReadMethodDefinitionsV39()
        {
            return ReadManualArray(header.methodsOffset, sectionTriplets[5].count, () =>
            {
                var def = new Il2CppMethodDefinition
                {
                    nameIndex = ReadUInt32(),
                    declaringType = ReadIndexValue(typeDefinitionIndexSize),
                    returnType = ReadIndexValue(typeIndexSize),
                    returnParameterToken = (int)ReadUInt32(),
                    parameterStart = ReadIndexValue(parameterDefinitionIndexSize),
                    genericContainerIndex = ReadIndexValue(genericContainerIndexSize),
                    token = ReadUInt32(),
                    flags = ReadUInt16(),
                    iflags = ReadUInt16(),
                    slot = ReadUInt16(),
                    parameterCount = ReadUInt16()
                };
                return def;
            });
        }

        private Il2CppParameterDefinition[] ReadParameterDefinitionsV39()
        {
            return ReadManualArray(header.parametersOffset, sectionTriplets[10].count, () =>
            {
                return new Il2CppParameterDefinition
                {
                    nameIndex = ReadUInt32(),
                    token = ReadUInt32(),
                    typeIndex_v39 = ReadUInt16()
                };
            });
        }

        private Il2CppFieldDefinition[] ReadFieldDefinitionsV39()
        {
            return ReadManualArray(header.fieldsOffset, sectionTriplets[11].count, () =>
            {
                return new Il2CppFieldDefinition
                {
                    nameIndex = ReadUInt32(),
                    typeIndex_v39 = ReadUInt16(),
                    token = ReadUInt32()
                };
            });
        }

        private Il2CppEventDefinition[] ReadEventDefinitionsV39()
        {
            return ReadManualArray(header.eventsOffset, sectionTriplets[3].count, () =>
            {
                return new Il2CppEventDefinition
                {
                    nameIndex = ReadUInt32(),
                    typeIndex = ReadIndexValue(typeIndexSize),
                    add = ReadInt32(),
                    remove = ReadInt32(),
                    raise = ReadInt32(),
                    token = ReadUInt32()
                };
            });
        }

        private Il2CppGenericParameter[] ReadGenericParametersV39()
        {
            return ReadManualArray(header.genericParametersOffset, sectionTriplets[12].count, () =>
            {
                return new Il2CppGenericParameter
                {
                    ownerIndex = ReadIndexValue(genericContainerIndexSize),
                    nameIndex = ReadUInt32(),
                    constraintsStart = ReadInt16(),
                    constraintsCount = ReadInt16(),
                    num = ReadUInt16(),
                    flags = ReadUInt16()
                };
            });
        }

        private Il2CppFieldRef[] ReadFieldRefsV39()
        {
            return ReadManualArray(header.fieldRefsOffset, sectionTriplets[22].count, () =>
            {
                return new Il2CppFieldRef
                {
                    typeIndex = ReadIndexValue(typeIndexSize),
                    fieldIndex = ReadInt32()
                };
            });
        }

        private int[] ReadIndexArray(uint offset, int byteSize, int width)
        {
            var count = width == 0 ? 0 : byteSize / width;
            return ReadManualArray(offset, count, () => ReadIndexValue(width));
        }
    }
}
