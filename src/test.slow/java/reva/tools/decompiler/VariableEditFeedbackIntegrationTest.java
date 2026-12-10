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
package reva.tools.decompiler;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import reva.RevaIntegrationTestBase;

/**
 * rename-variables and change-variable-datatypes must say which of the names
 * they were given matched nothing, and which names the function does have.
 * In recorded sessions one successful rename in five dropped names silently.
 */
public class VariableEditFeedbackIntegrationTest extends RevaIntegrationTestBase {

    private static final String FUNCTION = "add_two";
    private String programPath;

    @Before
    public void setUpFunction() throws Exception {
        programPath = program.getDomainFile().getPathname();
        Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01000300);

        // int add_two(int, int): push ebp; mov ebp,esp; mov eax,[ebp+8]; add eax,[ebp+0xc]; pop ebp; ret
        byte[] code = { 0x55, (byte) 0x8B, (byte) 0xEC, (byte) 0x8B, 0x45, 0x08,
            0x03, 0x45, 0x0C, 0x5D, (byte) 0xC3 };
        int txId = program.startTransaction("Create add_two");
        try {
            program.getMemory().setBytes(entry, code);
            new DisassembleCommand(entry, null, true).applyTo(program);
            program.getFunctionManager().createFunction(FUNCTION, entry,
                new AddressSet(entry, entry.add(code.length - 1)), SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }
        env.open(program);
    }

    private record Outcome(boolean isError, String text) {
        JsonNode json() {
            try {
                return new ObjectMapper().readTree(text);
            } catch (Exception e) {
                throw new AssertionError("not JSON: " + text, e);
            }
        }
    }

    private Outcome call(String tool, String mappingKey, Map<String, String> mappings) throws Exception {
        Outcome[] outcome = new Outcome[1];
        withMcpClient(createMcpTransport(), client -> {
            client.initialize();
            CallToolResult read = client.callTool(new CallToolRequest("get-decompilation",
                Map.of("programPath", programPath, "functionNameOrAddress", FUNCTION)));
            String decompilation = ((TextContent) read.content().get(0)).text();
            assertFalse(decompilation, read.isError());
            assertTrue("test setup: expected param_1 and param_2 in " + decompilation,
                decompilation.contains("param_1") && decompilation.contains("param_2"));

            Map<String, Object> args = new HashMap<>();
            args.put("programPath", programPath);
            args.put("functionNameOrAddress", FUNCTION);
            args.put(mappingKey, mappings);
            CallToolResult result = client.callTool(new CallToolRequest(tool, args));
            outcome[0] = new Outcome(Boolean.TRUE.equals(result.isError()),
                ((TextContent) result.content().get(0)).text());
        });
        return outcome[0];
    }

    private static List<String> strings(JsonNode array) {
        List<String> values = new ArrayList<>();
        if (array != null) {
            array.forEach(node -> values.add(node.asText()));
        }
        return values;
    }

    // -------- rename-variables --------

    @Test
    public void renameWithNoMatchNamesTheVariablesThatExist() throws Exception {
        Outcome outcome = call("rename-variables", "variableMappings", Map.of("nBytes", "length"));

        assertTrue(outcome.text(), outcome.isError());
        assertTrue(outcome.text(), outcome.text().contains("No matching variables found to rename"));
        assertTrue(outcome.text(), outcome.text().contains("nBytes"));
        assertTrue(outcome.text(), outcome.text().contains("param_1"));
        assertTrue(outcome.text(), outcome.text().contains("param_2"));
    }

    @Test
    public void renameReportsTheNamesItDidNotFind() throws Exception {
        Outcome outcome = call("rename-variables", "variableMappings",
            Map.of("param_1", "first", "nBytes", "length"));

        assertFalse(outcome.text(), outcome.isError());
        JsonNode json = outcome.json();
        assertEquals(1, json.get("renamedCount").asInt());
        assertEquals(List.of("nBytes"), strings(json.get("notFound")));
        List<String> variables = strings(json.get("variables"));
        assertTrue(variables.toString(), variables.contains("first"));
        assertTrue(variables.toString(), variables.contains("param_2"));
        assertFalse(variables.toString(), variables.contains("param_1"));
    }

    @Test
    public void renameOfEveryNameAddsNothingToTheResult() throws Exception {
        Outcome outcome = call("rename-variables", "variableMappings",
            Map.of("param_1", "first", "param_2", "second"));

        assertFalse(outcome.text(), outcome.isError());
        JsonNode json = outcome.json();
        assertEquals(2, json.get("renamedCount").asInt());
        assertFalse(json.has("notFound"));
        assertFalse(json.has("variables"));
        assertFalse(json.has("failed"));
    }

    @Test
    public void renameToANameInUseSaysSo() throws Exception {
        Outcome outcome = call("rename-variables", "variableMappings", Map.of("param_1", "param_2"));

        assertTrue(outcome.text(), outcome.isError());
        assertFalse("the variable was found; the name was the problem: " + outcome.text(),
            outcome.text().contains("No matching variables"));
        assertTrue(outcome.text(), outcome.text().contains("param_1"));
        assertTrue(outcome.text(), outcome.text().contains("param_2"));
    }

    @Test
    public void renameReportsAFailedNameBesideTheOnesThatWorked() throws Exception {
        Map<String, String> mappings = new java.util.LinkedHashMap<>();
        mappings.put("param_2", "second");
        mappings.put("param_1", "second");
        Outcome outcome = call("rename-variables", "variableMappings", mappings);

        assertFalse(outcome.text(), outcome.isError());
        JsonNode json = outcome.json();
        assertEquals(1, json.get("renamedCount").asInt());
        assertEquals(1, json.get("failed").size());
        assertTrue(json.get("failed").get(0).has("variable"));
        assertTrue(json.get("failed").get(0).has("reason"));
    }

    // -------- change-variable-datatypes --------

    @Test
    public void retypeWithNoMatchNamesTheVariablesThatExist() throws Exception {
        Outcome outcome = call("change-variable-datatypes", "datatypeMappings", Map.of("argc", "int"));

        assertTrue(outcome.text(), outcome.isError());
        assertTrue(outcome.text(),
            outcome.text().contains("No matching variables found to change data types"));
        assertTrue(outcome.text(), outcome.text().contains("argc"));
        assertTrue(outcome.text(), outcome.text().contains("param_1"));
    }

    @Test
    public void retypeReportsTheNamesItDidNotFind() throws Exception {
        Outcome outcome = call("change-variable-datatypes", "datatypeMappings",
            Map.of("param_1", "char *", "argc", "int"));

        assertFalse(outcome.text(), outcome.isError());
        JsonNode json = outcome.json();
        assertEquals(1, json.get("changedCount").asInt());
        assertEquals(List.of("argc"), strings(json.get("notFound")));
        assertTrue(strings(json.get("variables")).contains("param_1"));
    }
}
