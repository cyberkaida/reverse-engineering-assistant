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
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import reva.RevaIntegrationTestBase;

/**
 * A default name carries its address (FUN_01000300). Once the function is
 * renamed no symbol of that name exists, yet models go on using it: in recorded
 * sessions about half the "Function not found" errors were such names.
 */
public class DefaultFunctionNameIntegrationTest extends RevaIntegrationTestBase {

    private String programPath;
    private Address entry;

    private Address addr(long offset) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    @Before
    public void setUpRenamedFunction() throws Exception {
        programPath = program.getDomainFile().getPathname();
        entry = addr(0x01000300);
        // push ebp; mov ebp,esp; mov eax,[ebp+8]; add eax,[ebp+0xc]; pop ebp; ret
        byte[] code = { 0x55, (byte) 0x8B, (byte) 0xEC, (byte) 0x8B, 0x45, 0x08,
            0x03, 0x45, 0x0C, 0x5D, (byte) 0xC3 };
        int txId = program.startTransaction("Create and rename a function");
        try {
            program.getMemory().setBytes(entry, code);
            new DisassembleCommand(entry, null, true).applyTo(program);
            Function function = program.getFunctionManager().createFunction(null, entry,
                new AddressSet(entry, entry.add(code.length - 1)), SourceType.DEFAULT);
            assertEquals("FUN_01000300", function.getName());
            function.setName("download_payload", SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }
        env.open(program);
    }

    private String call(String tool, Map<String, Object> extra) throws Exception {
        String[] text = new String[1];
        withMcpClient(createMcpTransport(), client -> {
            client.initialize();
            Map<String, Object> args = new HashMap<>(extra);
            args.put("programPath", programPath);
            CallToolResult result = client.callTool(new CallToolRequest(tool, args));
            text[0] = (Boolean.TRUE.equals(result.isError()) ? "ERROR: " : "") +
                ((TextContent) result.content().get(0)).text();
        });
        return text[0];
    }

    @Test
    public void staleDefaultNameResolvesToTheRenamedFunction() {
        assertEquals(entry, AddressUtil.resolveAddressOrSymbol(program, "FUN_01000300"));
    }

    @Test
    public void decompilationByStaleDefaultNameReturnsTheRenamedFunction() throws Exception {
        String text = call("get-decompilation", Map.of("functionNameOrAddress", "FUN_01000300"));

        assertFalse(text, text.startsWith("ERROR"));
        assertTrue(text, text.contains("download_payload"));
    }

    @Test
    public void crossReferencesAcceptAStaleDefaultName() throws Exception {
        String text = call("find-cross-references",
            Map.of("location", "FUN_01000300", "direction", "to"));

        assertFalse(text, text.startsWith("ERROR"));
    }

    @Test
    public void aSymbolReallyNamedLikeADefaultNameWins() throws Exception {
        int txId = program.startTransaction("Label with a default-looking name");
        try {
            program.getSymbolTable().createLabel(addr(0x01000800), "FUN_01000300",
                SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }

        assertEquals(addr(0x01000800), AddressUtil.resolveAddressOrSymbol(program, "FUN_01000300"));
    }

    @Test
    public void defaultNameForAnAddressInsideAFunctionNamesThatFunction() throws Exception {
        assertNull(AddressUtil.resolveAddressOrSymbol(program, "FUN_01000305"));

        String text = call("get-decompilation", Map.of("functionNameOrAddress", "FUN_01000305"));

        assertTrue(text, text.startsWith("ERROR"));
        assertTrue(text, text.contains("Function not found: FUN_01000305"));
        assertTrue(text, text.contains("inside download_payload"));
        assertTrue(text, text.contains("0x01000300"));
    }

    @Test
    public void defaultNameWhereNoFunctionStartsSaysSo() throws Exception {
        String text = call("get-decompilation", Map.of("functionNameOrAddress", "FUN_01000f00"));

        assertTrue(text, text.startsWith("ERROR"));
        assertTrue(text, text.contains("No function starts at 0x01000f00"));
    }

    @Test
    public void notFoundIsSaidOnce() throws Exception {
        String text = call("rename-variables",
            Map.of("functionNameOrAddress", "FUN_01000f00", "variableMappings", Map.of("a", "b")));

        assertTrue(text, text.startsWith("ERROR"));
        assertFalse(text, text.contains("Function not found: Function not found"));
        assertTrue(text, text.contains("No function starts at 0x01000f00"));
    }
}
