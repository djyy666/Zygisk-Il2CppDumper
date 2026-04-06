using System;

namespace Il2CppDumper
{
    public class Il2CppGlobalMetadataHeader
    {
        public uint sanity;
        public int version;
        public uint stringLiteralOffset;
        public int stringLiteralSize;
        public uint stringLiteralDataOffset;
        public int stringLiteralDataSize;
        public uint stringOffset;
        public int stringSize;
        public uint eventsOffset;
        public int eventsSize;
        public uint propertiesOffset;
        public int propertiesSize;
        public uint methodsOffset;
        public int methodsSize;
        public uint parameterDefaultValuesOffset;
        public int parameterDefaultValuesSize;
        public uint fieldDefaultValuesOffset;
        public int fieldDefaultValuesSize;
        public uint fieldAndParameterDefaultValueDataOffset;
        public int fieldAndParameterDefaultValueDataSize;
        public uint fieldMarshaledSizesOffset;
        public int fieldMarshaledSizesSize;
        public uint parametersOffset;
        public int parametersSize;
        public uint fieldsOffset;
        public int fieldsSize;
        public uint genericParametersOffset;
        public int genericParametersSize;
        public uint genericParameterConstraintsOffset;
        public int genericParameterConstraintsSize;
        public uint genericContainersOffset;
        public int genericContainersSize;
        public uint nestedTypesOffset;
        public int nestedTypesSize;
        public uint interfacesOffset;
        public int interfacesSize;
        public uint vtableMethodsOffset;
        public int vtableMethodsSize;
        public int interfaceOffsetsOffset;
        public int interfaceOffsetsSize;
        public uint typeDefinitionsOffset;
        public int typeDefinitionsSize;
        public uint rgctxEntriesOffset;
        public int rgctxEntriesCount;
        public uint imagesOffset;
        public int imagesSize;
        public uint assembliesOffset;
        public int assembliesSize;
        public uint metadataUsageListsOffset;
        public int metadataUsageListsCount;
        public uint metadataUsagePairsOffset;
        public int metadataUsagePairsCount;
        public uint fieldRefsOffset;
        public int fieldRefsSize;
        public int referencedAssembliesOffset;
        public int referencedAssembliesSize;
        public uint attributesInfoOffset;
        public int attributesInfoCount;
        public uint attributeTypesOffset;
        public int attributeTypesCount;
        public uint attributeDataOffset;
        public int attributeDataSize;
        public uint attributeDataRangeOffset;
        public int attributeDataRangeSize;
        public int unresolvedVirtualCallParameterTypesOffset;
        public int unresolvedVirtualCallParameterTypesSize;
        public int unresolvedVirtualCallParameterRangesOffset;
        public int unresolvedVirtualCallParameterRangesSize;
        public int windowsRuntimeTypeNamesOffset;
        public int windowsRuntimeTypeNamesSize;
        public int managedTypeIndicesOffset;
        public int managedTypeIndicesSize;
        public int windowsRuntimeCustomAttributeDataOffset;
        public int windowsRuntimeCustomAttributeDataSize;
        public int exportedTypeDefinitionsOffset;
        public int exportedTypeDefinitionsSize;
    }

    public class Il2CppAssemblyDefinition
    {
        public int imageIndex;
        [Version(Min = 24.1)]
        public uint token;
        [Version(Max = 24)]
        public int customAttributeIndex;
        [Version(Min = 20)]
        public int referencedAssemblyStart;
        [Version(Min = 20)]
        public int referencedAssemblyCount;
        public Il2CppAssemblyNameDefinition aname;
    }

    public class Il2CppAssemblyNameDefinition
    {
        public uint nameIndex;
        public uint cultureIndex;
        [Version(Max = 24.3)]
        public int hashValueIndex;
        public uint publicKeyIndex;
        public uint hash_alg;
        public int hash_len;
        public uint flags;
        public int major;
        public int minor;
        public int build;
        public int revision;
        [ArrayLength(Length = 8)]
        public byte[] public_key_token;
    }

    public class Il2CppImageDefinition
    {
        public uint nameIndex;
        public int assemblyIndex;

        public int typeStart;
        public uint typeCount;

        [Version(Min = 24)]
        public int exportedTypeStart;
        [Version(Min = 24)]
        public uint exportedTypeCount;

        public int entryPointIndex;
        [Version(Min = 19)]
        public uint token;

        [Version(Min = 24.1)]
        public int customAttributeStart;
        [Version(Min = 24.1)]
        public uint customAttributeCount;
    }

    public class Il2CppTypeDefinition
    {
        [Version(Max = 31)]
        public uint nameIndex;
        [Version(Max = 31)]
        public uint namespaceIndex;
        [Version(Max = 24)]
        public int customAttributeIndex;
        [Version(Max = 31)]
        public int byvalTypeIndex;
        [Version(Max = 24.5)]
        public int byrefTypeIndex;

        [Version(Max = 31)]
        public int declaringTypeIndex;
        [Version(Max = 31)]
        public int parentIndex;
        [Version(Max = 31)]
        public int elementTypeIndex;

        [Version(Max = 24.1)]
        public int rgctxStartIndex;
        [Version(Max = 24.1)]
        public int rgctxCount;

        [Version(Max = 31)]
        public int genericContainerIndex;

        [Version(Max = 22)]
        public int delegateWrapperFromManagedToNativeIndex;
        [Version(Max = 22)]
        public int marshalingFunctionsIndex;
        [Version(Min = 21, Max = 22)]
        public int ccwFunctionIndex;
        [Version(Min = 21, Max = 22)]
        public int guidIndex;

        [Version(Max = 31)]
        public uint flags;

        [Version(Max = 31)]
        public int fieldStart;
        [Version(Max = 31)]
        public int methodStart;
        [Version(Max = 31)]
        public int eventStart;
        [Version(Max = 31)]
        public int propertyStart;
        [Version(Max = 31)]
        public int nestedTypesStart;
        [Version(Max = 31)]
        public int interfacesStart;
        [Version(Max = 31)]
        public int vtableStart;
        [Version(Max = 31)]
        public int interfaceOffsetsStart;

        [Version(Max = 31)]
        public ushort method_count;
        [Version(Max = 31)]
        public ushort property_count;
        [Version(Max = 31)]
        public ushort field_count;
        [Version(Max = 31)]
        public ushort event_count;
        [Version(Max = 31)]
        public ushort nested_type_count;
        [Version(Max = 31)]
        public ushort vtable_count;
        [Version(Max = 31)]
        public ushort interfaces_count;
        [Version(Max = 31)]
        public ushort interface_offsets_count;

        [Version(Max = 31)]
        public uint bitfield;
        [Version(Min = 19, Max = 31)]
        public uint token;

        // v39 optimization: TypeDefinition might be just a set of indices or compressed.
        // For now, let's assume it's 6 bytes as indicated by triplet Size/Count.
        [Version(Min = 39)]
        public uint nameIndex_v39;
        [Version(Min = 39)]
        public ushort flags_v39;

        public bool IsValueType => (Version >= 39) ? false : (bitfield & 0x1) == 1; // Placeholder
        public bool IsEnum => (Version >= 39) ? false : ((bitfield >> 1) & 0x1) == 1; // Placeholder
        public double Version { get; set; }
    }

    public class Il2CppMethodDefinition
    {
        public uint nameIndex;
        public int declaringType;
        public int returnType;
        [Version(Max = 31)]
        public int returnParameterToken;
        public int parameterStart;
        [Version(Max = 24)]
        public int customAttributeIndex;
        public int genericContainerIndex;
        [Version(Max = 24.1)]
        public int methodIndex;
        [Version(Max = 24.1)]
        public int invokerIndex;
        [Version(Max = 24.1)]
        public int delegateWrapperIndex;
        [Version(Max = 24.1)]
        public int rgctxStartIndex;
        [Version(Max = 24.1)]
        public int rgctxCount;
        public uint token;
        public ushort flags;
        public ushort iflags;
        [Version(Max = 31)]
        public ushort slot;
        public ushort parameterCount;
    }

    public class Il2CppParameterDefinition
    {
        public uint nameIndex;
        public uint token;
        [Version(Max = 24)]
        public int customAttributeIndex;
        [Version(Max = 31)]
        public int typeIndex;
        [Version(Min = 39)]
        public ushort typeIndex_v39;
    }

    public class Il2CppFieldDefinition
    {
        public uint nameIndex;
        [Version(Max = 31)]
        public int typeIndex;
        [Version(Min = 39)]
        public ushort typeIndex_v39;
        [Version(Max = 24)]
        public int customAttributeIndex;
        [Version(Min = 19)]
        public uint token;
    }

    public class Il2CppFieldDefaultValue
    {
        [Version(Max = 31)]
        public int fieldIndex;
        [Version(Max = 31)]
        public int typeIndex;
        [Version(Max = 31)]
        public int dataIndex;

        [Version(Min = 39)]
        public int fieldIndex_v39;
        [Version(Min = 39)]
        public int dataIndex_v39;
        [Version(Min = 39)]
        public ushort typeIndex_v39;

        public int GetDataIndex(double version) => version >= 39 ? dataIndex_v39 : dataIndex;
        public int GetTypeIndex(double version) => version >= 39 ? typeIndex_v39 : typeIndex;
        public int GetFieldIndex(double version) => version >= 39 ? fieldIndex_v39 : fieldIndex;
    }

    public class Il2CppPropertyDefinition
    {
        public uint nameIndex;
        public int get;
        public int set;
        public uint attrs;
        [Version(Max = 24)]
        public int customAttributeIndex;
        [Version(Min = 19)]
        public uint token;
    }

    public class Il2CppCustomAttributeTypeRange
    {
        [Version(Min = 24.1)]
        public uint token;
        public int start;
        public int count;
    }

    public class Il2CppMetadataUsageList
    {
        public uint start;
        public uint count;
    }

    public class Il2CppMetadataUsagePair
    {
        public uint destinationIndex;
        public uint encodedSourceIndex;
    }

    public class Il2CppStringLiteral
    {
        [Version(Max = 31)]
        public uint length;
        public int dataIndex;
    }

    public class Il2CppParameterDefaultValue
    {
        [Version(Max = 31)]
        public int parameterIndex;
        [Version(Max = 31)]
        public int typeIndex;
        [Version(Max = 31)]
        public int dataIndex;

        [Version(Min = 39)]
        public int dataIndex_v39;
        [Version(Min = 39)]
        public ushort typeIndex_v39;
        [Version(Min = 39)]
        public int parameterIndex_v39;

        public int GetDataIndex(double version) => version >= 39 ? dataIndex_v39 : dataIndex;
        public int GetTypeIndex(double version) => version >= 39 ? (int)typeIndex_v39 : typeIndex;
        public int GetParameterIndex(double version) => version >= 39 ? (int)parameterIndex_v39 : parameterIndex;
    }

    public class Il2CppEventDefinition
    {
        public uint nameIndex;
        public int typeIndex;
        public int add;
        public int remove;
        public int raise;
        [Version(Max = 24)]
        public int customAttributeIndex;
        [Version(Min = 19)]
        public uint token;
    }

    public class Il2CppGenericContainer
    {
        public int ownerIndex;
        public int type_argc;
        public int is_method;
        public int genericParameterStart;
    }

    public class Il2CppFieldRef
    {
        public int typeIndex;
        public int fieldIndex;
    }

    public class Il2CppGenericParameter
    {
        [Version(Max = 31)]
        public int ownerIndex;
        public uint nameIndex;
        public short constraintsStart;
        public short constraintsCount;
        public ushort num;
        public ushort flags;
    }

    public enum Il2CppRGCTXDataType
    {
        IL2CPP_RGCTX_DATA_INVALID,
        IL2CPP_RGCTX_DATA_TYPE,
        IL2CPP_RGCTX_DATA_CLASS,
        IL2CPP_RGCTX_DATA_METHOD,
        IL2CPP_RGCTX_DATA_ARRAY,
        IL2CPP_RGCTX_DATA_CONSTRAINED,
    }

    public class Il2CppRGCTXDefinitionData
    {
        public int rgctxDataDummy;
        public int methodIndex => rgctxDataDummy;
        public int typeIndex => rgctxDataDummy;
    }

    public class Il2CppRGCTXDefinition
    {
        public Il2CppRGCTXDataType type => type_post29 == 0 ? (Il2CppRGCTXDataType)type_pre29 : (Il2CppRGCTXDataType)type_post29;
        [Version(Max = 27.1)]
        public int type_pre29;
        [Version(Min = 29)]
        public ulong type_post29;
        [Version(Max = 27.1)]
        public Il2CppRGCTXDefinitionData data;
        [Version(Min = 27.2)]
        public ulong _data;
    }

    public enum Il2CppMetadataUsage
    {
        kIl2CppMetadataUsageInvalid,
        kIl2CppMetadataUsageTypeInfo,
        kIl2CppMetadataUsageIl2CppType,
        kIl2CppMetadataUsageMethodDef,
        kIl2CppMetadataUsageFieldInfo,
        kIl2CppMetadataUsageStringLiteral,
        kIl2CppMetadataUsageMethodRef,
    };

    public class Il2CppCustomAttributeDataRange
    {
        public uint token;
        public uint startOffset;
    }
}
