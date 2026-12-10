package reva.util;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import reva.RevaHeadlessIntegrationTestBase;

public class TypeArchivesTest extends RevaHeadlessIntegrationTestBase {

    private static boolean resolves(DataTypeManager[] dtms, String name) {
        for (DataTypeManager dtm : dtms) {
            List<DataType> found = new ArrayList<>();
            dtm.findDataTypes(name, found);
            if (!found.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    @Test
    public void windowsProgramSeesWin32AndClibTypes() {
        DataTypeManager[] dtms = TypeArchives.forProgram(program);
        assertTrue("HANDLE should resolve", resolves(dtms, "HANDLE"));
        assertTrue("DWORD should resolve", resolves(dtms, "DWORD"));
        assertTrue("size_t should resolve", resolves(dtms, "size_t"));
    }

    @Test
    public void archivesAreCachedPerJvm() {
        assertSame(TypeArchives.forProgram(program)[0], TypeArchives.forProgram(program)[0]);
    }

    private void addStructure(String name) {
        int txId = program.startTransaction("Add " + name);
        try {
            program.getDataTypeManager().addDataType(
                new ghidra.program.model.data.StructureDataType(name, 4), null);
        }
        finally {
            program.endTransaction(txId, true);
        }
    }

    @Test
    public void similarNamesIgnoreUnderscoresAndCase() {
        addStructure("_curl");

        assertEquals("_curl", TypeArchives.similarTypeNames(program, "CURL", 5).get(0));
    }

    @Test
    public void similarNamesLookPastPointersAndStructKeyword() {
        addStructure("ImportEntry_t");

        assertTrue(TypeArchives.similarTypeNames(program, "struct ImportEntry *", 5)
            .contains("ImportEntry_t"));
    }

    @Test
    public void similarNamesIncludeLongerNamesThatContainTheWord() {
        addStructure("curl_easy_handle");

        assertTrue(TypeArchives.similarTypeNames(program, "curl_easy", 5)
            .contains("curl_easy_handle"));
    }

    @Test
    public void similarNamesComeFromTheArchivesToo() {
        assertTrue(TypeArchives.similarTypeNames(program, "critical_section", 5)
            .contains("CRITICAL_SECTION"));
    }

    @Test
    public void programTypesComeBeforeArchiveTypes() {
        addStructure("_CRITICAL_SECTION_");

        assertEquals("_CRITICAL_SECTION_",
            TypeArchives.similarTypeNames(program, "critical_section", 5).get(0));
    }

    @Test
    public void similarNamesAreCapped() {
        assertTrue(TypeArchives.similarTypeNames(program, "HANDLE", 3).size() <= 3);
    }

    @Test
    public void nothingSimilarGivesAnEmptyList() {
        assertTrue(TypeArchives.similarTypeNames(program, "Zzqqxxj", 5).isEmpty());
    }

    @Test
    public void shortNamesDoNotMatchEverythingThatContainsThem() {
        // "it" is inside thousands of names; a hint list of those is noise
        assertTrue(TypeArchives.similarTypeNames(program, "it", 5).isEmpty());
    }

    @Test
    public void shorterNamesInsideTheAskedNameAreNotSuggested() {
        addStructure("Entry");

        assertFalse(TypeArchives.similarTypeNames(program, "ImportEntry", 5).contains("Entry"));
    }
}
