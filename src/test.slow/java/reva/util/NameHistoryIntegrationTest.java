/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package reva.util;

import static org.junit.Assert.*;

import java.util.HashMap;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import reva.RevaIntegrationTestBase;

/**
 * Ghidra keeps every rename in the program's label history. A name a function
 * or label used to have still finds it, so a model that goes on using the name
 * it read before a rename is not told the thing does not exist.
 */
public class NameHistoryIntegrationTest extends RevaIntegrationTestBase {

    private static final byte[] CODE = { 0x55, (byte) 0x8B, (byte) 0xEC, (byte) 0x8B, 0x45, 0x08,
        0x03, 0x45, 0x0C, 0x5D, (byte) 0xC3 };

    private String programPath;

    private Address addr(long offset) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    private interface Change {
        void run() throws Exception;
    }

    private void inTransaction(Change change) throws Exception {
        int txId = program.startTransaction("test setup");
        try {
            change.run();
        } finally {
            program.endTransaction(txId, true);
        }
    }

    /** A function at {@code offset} that has carried each of {@code names} in turn. */
    private Function functionRenamedThrough(long offset, String... names) throws Exception {
        Function[] function = new Function[1];
        inTransaction(() -> {
            Address entry = addr(offset);
            program.getMemory().setBytes(entry, CODE);
            new DisassembleCommand(entry, null, true).applyTo(program);
            function[0] = program.getFunctionManager().createFunction(names[0], entry,
                new AddressSet(entry, entry.add(CODE.length - 1)), SourceType.USER_DEFINED);
            for (int i = 1; i < names.length; i++) {
                function[0].setName(names[i], SourceType.USER_DEFINED);
            }
        });
        return function[0];
    }

    @Before
    public void setUpProgram() throws Exception {
        programPath = program.getDomainFile().getPathname();
        env.open(program);
    }

    private String call(String tool, Map<String, Object> extra) throws Exception {
        String[] text = new String[1];
        withMcpClient(createMcpTransport(), client -> {
            client.initialize();
            Map<String, Object> args = new HashMap<>(extra);
            args.put("programPath", programPath);
            CallToolResult result = client.callTool(new CallToolRequest(tool, args));
            StringBuilder all = new StringBuilder(Boolean.TRUE.equals(result.isError()) ? "ERROR: " : "");
            result.content().forEach(block -> all.append(((TextContent) block).text()).append('\n'));
            text[0] = all.toString().trim();
        });
        return text[0];
    }

    @Test
    public void formerFunctionNameResolves() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        assertEquals(addr(0x01000300), AddressUtil.resolveAddressOrSymbol(program, "parse_config"));
    }

    @Test
    public void everyEarlierNameInAChainResolves() throws Exception {
        functionRenamedThrough(0x01000300, "first_name", "second_name", "third_name");

        assertEquals(addr(0x01000300), AddressUtil.resolveAddressOrSymbol(program, "first_name"));
        assertEquals(addr(0x01000300), AddressUtil.resolveAddressOrSymbol(program, "second_name"));
    }

    @Test
    public void formerLabelNameResolves() throws Exception {
        inTransaction(() -> {
            Symbol label = program.getSymbolTable().createLabel(addr(0x01000800), "g_old",
                SourceType.USER_DEFINED);
            label.setName("g_config", SourceType.USER_DEFINED);
        });

        assertEquals(addr(0x01000800), AddressUtil.resolveAddressOrSymbol(program, "g_old"));
    }

    @Test
    public void decompilationByFormerNameReturnsTheFunctionUnderItsCurrentName() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        String text = call("get-decompilation", Map.of("functionNameOrAddress", "parse_config"));

        assertFalse(text, text.startsWith("ERROR"));
        assertTrue(text, text.contains("load_settings"));
    }

    @Test
    public void aCurrentSymbolOfThatNameWinsOverHistory() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");
        functionRenamedThrough(0x01000400, "parse_config");

        assertEquals(addr(0x01000400), AddressUtil.resolveAddressOrSymbol(program, "parse_config"));
    }

    @Test
    public void aNameTwoThingsUsedToHaveIsNotGuessed() throws Exception {
        functionRenamedThrough(0x01000300, "helper", "encode_block");
        functionRenamedThrough(0x01000400, "helper", "decode_block");

        assertNull(AddressUtil.resolveAddressOrSymbol(program, "helper"));

        String text = call("get-decompilation", Map.of("functionNameOrAddress", "helper"));
        assertTrue(text, text.startsWith("ERROR"));
        assertTrue(text, text.contains("encode_block"));
        assertTrue(text, text.contains("decode_block"));
        assertTrue(text, text.contains("0x01000300"));
    }

    @Test
    public void aNameWhoseSymbolWasDeletedDoesNotResolve() throws Exception {
        inTransaction(() -> {
            Symbol label = program.getSymbolTable().createLabel(addr(0x01000800), "g_gone",
                SourceType.USER_DEFINED);
            label.setName("g_later", SourceType.USER_DEFINED);
            label.delete();
        });

        assertNull(AddressUtil.resolveAddressOrSymbol(program, "g_gone"));
    }

    @Test
    public void aNameNeverUsedDoesNotResolve() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        assertNull(AddressUtil.resolveAddressOrSymbol(program, "never_a_name"));
    }

    // -------- the result says the name is no longer current --------

    private static com.fasterxml.jackson.databind.JsonNode json(String text) throws Exception {
        return new com.fasterxml.jackson.databind.ObjectMapper().readTree(text);
    }

    @Test
    public void resultNamesTheCurrentNameWhenAFormerNameWasUsed() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        String text = call("get-decompilation", Map.of("functionNameOrAddress", "parse_config"));

        assertFalse(text, text.startsWith("ERROR"));
        com.fasterxml.jackson.databind.JsonNode renamed = json(text).get("renamed");
        assertNotNull("result should say the name is stale: " + text, renamed);
        assertEquals(1, renamed.size());
        assertEquals("parse_config", renamed.get(0).get("asked").asText());
        assertEquals("load_settings", renamed.get(0).get("nowNamed").asText());
        assertEquals("0x01000300", renamed.get(0).get("address").asText());
    }

    @Test
    public void resultNamesTheCurrentNameWhenAStaleDefaultNameWasUsed() throws Exception {
        inTransaction(() -> {
            Address entry = addr(0x01000500);
            program.getMemory().setBytes(entry, CODE);
            new DisassembleCommand(entry, null, true).applyTo(program);
            program.getFunctionManager().createFunction("made_with_a_name", entry,
                new AddressSet(entry, entry.add(CODE.length - 1)), SourceType.USER_DEFINED);
        });

        String text = call("find-cross-references",
            Map.of("location", "FUN_01000500", "direction", "to"));

        assertFalse(text, text.startsWith("ERROR"));
        com.fasterxml.jackson.databind.JsonNode renamed = json(text).get("renamed");
        assertNotNull(text, renamed);
        assertEquals("FUN_01000500", renamed.get(0).get("asked").asText());
        assertEquals("made_with_a_name", renamed.get(0).get("nowNamed").asText());
    }

    @Test
    public void resultSaysNothingWhenTheCurrentNameWasUsed() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        String byName = call("get-decompilation", Map.of("functionNameOrAddress", "load_settings"));
        String byAddress = call("get-decompilation", Map.of("functionNameOrAddress", "0x01000300"));

        assertFalse(byName, json(byName).has("renamed"));
        assertFalse(byAddress, json(byAddress).has("renamed"));
    }

    @Test
    public void aNoteFromOneCallDoesNotLeakIntoTheNext() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        call("get-decompilation", Map.of("functionNameOrAddress", "parse_config"));
        String next = call("get-decompilation", Map.of("functionNameOrAddress", "load_settings"));

        assertFalse(next, json(next).has("renamed"));
    }

    @Test
    public void anErrorAfterResolvingAFormerNameStillSaysTheCurrentName() throws Exception {
        functionRenamedThrough(0x01000300, "parse_config", "load_settings");

        // No decompilation was read first, so the edit is refused; the model
        // should still learn the name it used is stale.
        String text = call("rename-variables",
            Map.of("functionNameOrAddress", "parse_config", "variableMappings", Map.of("a", "b")));

        assertTrue(text, text.startsWith("ERROR"));
        assertTrue(text, text.contains("parse_config is now named load_settings"));
    }
}
