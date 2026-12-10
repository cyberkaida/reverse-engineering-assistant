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

import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;

import reva.RevaIntegrationTestBase;

/**
 * Imported functions live in a library namespace at an EXTERNAL address. Tools
 * print both the name and the address, so both must be accepted back.
 */
public class ExternalSymbolResolutionIntegrationTest extends RevaIntegrationTestBase {

    private String programPath;
    private Address externalAddress;
    private Address localAddress;

    @Before
    public void setUpExternals() throws Exception {
        programPath = program.getDomainFile().getPathname();
        localAddress = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01003000);

        int txId = program.startTransaction("Create externals");
        try {
            externalAddress = program.getExternalManager()
                .addExtFunction("KERNEL32.DLL", "IsDebuggerPresent", null, SourceType.IMPORTED)
                .getExternalSpaceAddress();
            // "send" exists both as an import and as a label in memory (a thunk, in real programs)
            program.getExternalManager().addExtFunction("WS2_32.DLL", "send", null, SourceType.IMPORTED);
            program.getSymbolTable().createLabel(localAddress, "send", SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }
        env.open(program);
    }

    @Test
    public void importNameResolvesToItsExternalAddress() {
        assertEquals(externalAddress, AddressUtil.resolveAddressOrSymbol(program, "IsDebuggerPresent"));
    }

    @Test
    public void externalAddressTextResolves() {
        assertTrue(externalAddress.toString(), externalAddress.toString().startsWith("EXTERNAL:"));
        assertEquals(externalAddress,
            AddressUtil.resolveAddressOrSymbol(program, externalAddress.toString()));
    }

    @Test
    public void symbolInMemoryWinsOverImportOfTheSameName() {
        assertEquals(localAddress, AddressUtil.resolveAddressOrSymbol(program, "send"));
    }

    @Test
    public void unknownNameStillDoesNotResolve() {
        assertNull(AddressUtil.resolveAddressOrSymbol(program, "NoSuchImportAnywhere"));
    }

    @Test
    public void prototypeCanBeSetOnAnImportByName() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "IsDebuggerPresent",
                        "signature", "int IsDebuggerPresent(void)"
                    )
                ));
                if (result.isError()) {
                    fail("Tool should not have errors, but got: " +
                        ((TextContent) result.content().get(0)).text());
                }
                Function external = program.getFunctionManager().getFunctionAt(externalAddress);
                assertNotNull(external);
                assertEquals("int", external.getReturnType().getDisplayName());
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /** Digits alone could be hex or decimal; the tool asks instead of guessing. */
    @Test
    public void bareDigitAddressIsRefusedWithBothReadings() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            client.initialize();
            CallToolResult result = client.callTool(new CallToolRequest(
                "find-cross-references",
                Map.of("programPath", programPath, "location", "16789504", "direction", "to")));

            String text = ((TextContent) result.content().get(0)).text();
            assertTrue(text, result.isError());
            assertTrue(text, text.contains("Ambiguous address '16789504'"));
            assertTrue(text, text.contains("0x1003000"));
            assertTrue(text, text.contains("0x prefix"));
        });
    }

    private String callForText(String tool, Map<String, Object> args) throws Exception {
        String[] text = new String[1];
        withMcpClient(createMcpTransport(), client -> {
            client.initialize();
            CallToolResult result = client.callTool(new CallToolRequest(tool, args));
            text[0] = (result.isError() ? "ERROR: " : "") +
                ((TextContent) result.content().get(0)).text();
        });
        return text[0];
    }

    /** Recorded failure: find-cross-references to "IsDebuggerPresent" was "Invalid address or symbol". */
    @Test
    public void crossReferencesAcceptAnImportName() throws Exception {
        String text = callForText("find-cross-references",
            Map.of("programPath", programPath, "location", "IsDebuggerPresent", "direction", "to"));

        assertFalse(text, text.startsWith("ERROR"));
    }

    /** Recorded failure: resolve-thunk refused the EXTERNAL:... address other tools print. */
    @Test
    public void resolveThunkAcceptsAnExternalAddress() throws Exception {
        String text = callForText("resolve-thunk",
            Map.of("programPath", programPath, "address", externalAddress.toString()));

        assertFalse(text, text.contains("Invalid address or symbol"));
    }

    /** Recorded failure: get-referencers-decompiled could not resolve an import name. */
    @Test
    public void referencersDecompiledAcceptsAnImportName() throws Exception {
        String text = callForText("get-referencers-decompiled",
            Map.of("programPath", programPath, "addressOrSymbol", "IsDebuggerPresent"));

        assertFalse(text, text.contains("Could not resolve address or symbol"));
    }
}
