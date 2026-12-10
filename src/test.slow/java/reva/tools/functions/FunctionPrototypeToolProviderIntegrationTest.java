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
package reva.tools.functions;

import static org.junit.Assert.*;

import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import com.fasterxml.jackson.databind.JsonNode;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.PrototypeModel;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;

import reva.RevaIntegrationTestBase;

/**
 * Integration tests for function prototype tool
 */
public class FunctionPrototypeToolProviderIntegrationTest extends RevaIntegrationTestBase {

    private String programPath;
    private Address testAddr;
    private Address existingFuncAddr;

    @Before
    public void setUpTestData() throws Exception {
        programPath = program.getDomainFile().getPathname();
        
        // Use addresses within the existing memory block
        testAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01001000);
        existingFuncAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01002000);
        
        FunctionManager functionManager = program.getFunctionManager();
        
        int txId = program.startTransaction("Create Test Function");
        try {
            // Create an existing function to test updates
            Function existingFunc = functionManager.createFunction("oldFunction", existingFuncAddr,
                new AddressSet(existingFuncAddr, existingFuncAddr.add(50)), SourceType.USER_DEFINED);
            
            // Give it a simple signature to start with
            existingFunc.setReturnType(new IntegerDataType(), SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }
        
        // Open the program in the tool's ProgramManager
        env.open(program);
    }

    @Test
    public void testCreateFunctionFromSignature() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01001000",
                        "signature", "int main(int argc, char** argv)",
                        "createIfNotExists", true
                    )
                ));
                
                assertFalse("Tool should not have errors", result.isError());
                
                TextContent content = (TextContent) result.content().get(0);
                JsonNode jsonResult = objectMapper.readTree(content.text());
                
                // Check that function was created
                assertEquals(true, jsonResult.get("success").asBoolean());
                assertEquals(true, jsonResult.get("created").asBoolean());
                assertEquals("0x01001000", jsonResult.get("address").asText());
                
                // Check function info
                JsonNode functionInfo = jsonResult.get("function");
                assertEquals("main", functionInfo.get("name").asText());
                assertEquals("0x01001000", functionInfo.get("address").asText());
                assertEquals("int", functionInfo.get("returnType").asText());
                
                // Check parameters
                JsonNode parameters = functionInfo.get("parameters");
                assertEquals(2, parameters.size());
                assertEquals("argc", parameters.get(0).get("name").asText());
                assertEquals("int", parameters.get(0).get("dataType").asText());
                assertEquals("argv", parameters.get(1).get("name").asText());
                assertTrue(parameters.get(1).get("dataType").asText().contains("char"));
                
                // Verify function was actually created in program
                FunctionManager fm = program.getFunctionManager();
                Function createdFunc = fm.getFunctionAt(testAddr);
                assertNotNull("Function should exist in program", createdFunc);
                assertEquals("main", createdFunc.getName());
                assertEquals(2, createdFunc.getParameterCount());
                
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    @Test
    public void testUpdateExistingFunction() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01002000",
                        "signature", "void processData(char* buffer, int size, int* success)"
                    )
                ));
                
                if (result.isError()) {
                    TextContent errorContent = (TextContent) result.content().get(0);
                    fail("Tool should not have errors, but got: " + errorContent.text());
                }
                
                TextContent content = (TextContent) result.content().get(0);
                JsonNode jsonResult = objectMapper.readTree(content.text());
                
                // Check that function was updated, not created
                assertEquals(true, jsonResult.get("success").asBoolean());
                assertEquals(false, jsonResult.get("created").asBoolean());
                assertEquals("0x01002000", jsonResult.get("address").asText());
                
                // Check updated function info
                JsonNode functionInfo = jsonResult.get("function");
                assertEquals("processData", functionInfo.get("name").asText());
                assertEquals("void", functionInfo.get("returnType").asText());
                
                // Check parameters
                JsonNode parameters = functionInfo.get("parameters");
                assertEquals(3, parameters.size());
                assertEquals("buffer", parameters.get(0).get("name").asText());
                assertEquals("size", parameters.get(1).get("name").asText());
                assertEquals("success", parameters.get(2).get("name").asText());
                
                // Verify function was actually updated in program
                FunctionManager fm = program.getFunctionManager();
                Function updatedFunc = fm.getFunctionAt(existingFuncAddr);
                assertNotNull("Function should exist in program", updatedFunc);
                assertEquals("processData", updatedFunc.getName());
                assertEquals(3, updatedFunc.getParameterCount());
                assertEquals("buffer", updatedFunc.getParameter(0).getName());
                
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    @Test
    public void testInvalidSignature() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01001000",
                        "signature", "invalid signature without parens"
                    )
                ));
                
                assertTrue("Tool should have error for invalid signature", result.isError());
                TextContent content = (TextContent) result.content().get(0);
                assertTrue("Error message should mention parsing", 
                    content.text().contains("Failed to parse function signature"));
                
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    @Test
    public void testCreateIfNotExistsFalse() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01003000", // Address with no existing function
                        "signature", "void test()",
                        "createIfNotExists", false
                    )
                ));
                
                assertTrue("Tool should have error when function doesn't exist", result.isError());
                TextContent content = (TextContent) result.content().get(0);
                assertTrue("Error message should mention function doesn't exist", 
                    content.text().contains("Function does not exist"));
                
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    @Test
    public void testComplexSignature() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01004000",
                        "signature", "char* strncpy(char* dest, char* src, int n)"
                    )
                ));
                
                assertFalse("Tool should not have errors", result.isError());
                
                TextContent content = (TextContent) result.content().get(0);
                JsonNode jsonResult = objectMapper.readTree(content.text());
                
                // Check function info
                JsonNode functionInfo = jsonResult.get("function");
                assertEquals("strncpy", functionInfo.get("name").asText());
                assertTrue("Return type should be char pointer", 
                    functionInfo.get("returnType").asText().contains("char"));
                
                // Check parameters
                JsonNode parameters = functionInfo.get("parameters");
                assertEquals(3, parameters.size());
                assertEquals("dest", parameters.get(0).get("name").asText());
                assertEquals("src", parameters.get(1).get("name").asText());
                assertEquals("n", parameters.get(2).get("name").asText());
                
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    @Test
    public void testChangeAutoParameterTypeEnablesCustomStorage() throws Exception {
        // Create a function with __thiscall calling convention that has auto 'this' parameter
        Address thiscallAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01005000);

        int txId = program.startTransaction("Create __thiscall function");
        try {
            FunctionManager fm = program.getFunctionManager();
            Function thiscallFunc = fm.createFunction("Graphics_PostProcessPixelData", thiscallAddr,
                new AddressSet(thiscallAddr, thiscallAddr.add(50)), SourceType.USER_DEFINED);

            // Set calling convention to __thiscall (if available)
            CompilerSpec compilerSpec = program.getCompilerSpec();
            PrototypeModel[] callingConventions = compilerSpec.getCallingConventions();
            String thiscallConvention = null;
            for (PrototypeModel model : callingConventions) {
                if (model.getName().toLowerCase().contains("thiscall")) {
                    thiscallConvention = model.getName();
                    break;
                }
            }

            if (thiscallConvention != null) {
                thiscallFunc.setCallingConvention(thiscallConvention);
            }

            // Create a simple structure type for testing
            Structure myStruct = new StructureDataType("Graphics_Renderer", 0);
            myStruct.add(new IntegerDataType(), "field1", null);
            myStruct.add(new IntegerDataType(), "field2", null);
            program.getDataTypeManager().addDataType(myStruct, null);

        } finally {
            program.endTransaction(txId, true);
        }

        env.open(program);

        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();

                // Get the function to check initial state
                FunctionManager fm = program.getFunctionManager();
                Function beforeFunc = fm.getFunctionAt(thiscallAddr);
                assertNotNull("Function should exist", beforeFunc);

                // Check if it has auto-parameters before the change
                boolean hadAutoParams = false;
                for (Parameter param : beforeFunc.getParameters()) {
                    if (param.isAutoParameter()) {
                        hadAutoParams = true;
                        break;
                    }
                }

                // Try to change the 'this' parameter type to Graphics_Renderer*
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01005000",
                        "signature", "int Graphics_PostProcessPixelData(Graphics_Renderer* this, int imageData)"
                    )
                ));

                if (result.isError()) {
                    TextContent errorContent = (TextContent) result.content().get(0);
                    fail("Tool should not have errors, but got: " + errorContent.text());
                }

                TextContent content = (TextContent) result.content().get(0);
                JsonNode jsonResult = objectMapper.readTree(content.text());

                // Check that the tool succeeded
                assertEquals("Tool should succeed", true, jsonResult.get("success").asBoolean());

                // Check that custom storage is now enabled
                assertEquals("Custom storage should be enabled", true,
                    jsonResult.get("usingCustomStorage").asBoolean());

                // If there were auto-params, custom storage should have been enabled
                if (hadAutoParams) {
                    assertEquals("Custom storage should have been enabled automatically", true,
                        jsonResult.get("customStorageEnabled").asBoolean());
                }

                // Verify function was actually updated in program
                Function updatedFunc = fm.getFunctionAt(thiscallAddr);
                assertNotNull("Function should exist in program", updatedFunc);
                assertEquals("Graphics_PostProcessPixelData", updatedFunc.getName());

                // Verify the parameter type was actually changed
                Parameter[] params = updatedFunc.getParameters();
                assertTrue("Should have at least one parameter", params.length >= 1);

                // Check that 'this' parameter now has Graphics_Renderer* type
                Parameter thisParam = params[0];
                assertEquals("this", thisParam.getName());
                assertTrue("Parameter should be a pointer to Graphics_Renderer",
                    thisParam.getDataType().toString().contains("Graphics_Renderer"));

                // Verify custom storage is enabled in the actual function
                assertTrue("Function should have custom storage enabled",
                    updatedFunc.hasCustomVariableStorage());

            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    @Test
    public void testChangeRegularParameterDoesNotEnableCustomStorage() throws Exception {
        // Create a function with __thiscall calling convention that has auto 'this' parameter
        Address thiscallAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01006000);

        int txId = program.startTransaction("Create __thiscall function for regular param test");
        try {
            FunctionManager fm = program.getFunctionManager();
            Function thiscallFunc = fm.createFunction("processImage", thiscallAddr,
                new AddressSet(thiscallAddr, thiscallAddr.add(50)), SourceType.USER_DEFINED);

            // Set calling convention to __thiscall (if available)
            CompilerSpec compilerSpec = program.getCompilerSpec();
            PrototypeModel[] callingConventions = compilerSpec.getCallingConventions();
            String thiscallConvention = null;
            for (PrototypeModel model : callingConventions) {
                if (model.getName().toLowerCase().contains("thiscall")) {
                    thiscallConvention = model.getName();
                    break;
                }
            }

            if (thiscallConvention != null) {
                thiscallFunc.setCallingConvention(thiscallConvention);
            }

        } finally {
            program.endTransaction(txId, true);
        }

        env.open(program);

        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();

                // Get the function to check initial state
                FunctionManager fm = program.getFunctionManager();
                Function beforeFunc = fm.getFunctionAt(thiscallAddr);
                assertNotNull("Function should exist", beforeFunc);

                // Check initial state - should NOT have custom storage
                assertFalse("Function should not have custom storage initially",
                    beforeFunc.hasCustomVariableStorage());

                // Check if it has auto-parameters
                boolean hasAutoParams = false;
                for (Parameter param : beforeFunc.getParameters()) {
                    if (param.isAutoParameter()) {
                        hasAutoParams = true;
                        break;
                    }
                }

                // Only continue test if the function actually has auto-parameters
                if (!hasAutoParams) {
                    // Skip test if no auto-params (calling convention doesn't inject them)
                    return;
                }

                // Change ONLY a regular parameter, NOT the 'this' parameter
                // Keep 'void *this' unchanged, but change int to char*
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01006000",
                        "signature", "void processImage(void* this, char* imageData)"
                    )
                ));

                if (result.isError()) {
                    TextContent errorContent = (TextContent) result.content().get(0);
                    fail("Tool should not have errors, but got: " + errorContent.text());
                }

                TextContent content = (TextContent) result.content().get(0);
                JsonNode jsonResult = objectMapper.readTree(content.text());

                // Check that the tool succeeded
                assertEquals("Tool should succeed", true, jsonResult.get("success").asBoolean());

                // Custom storage should NOT have been enabled since we didn't change the auto-parameter
                assertEquals("Custom storage should NOT be enabled", false,
                    jsonResult.get("customStorageEnabled").asBoolean());
                assertEquals("Function should NOT be using custom storage", false,
                    jsonResult.get("usingCustomStorage").asBoolean());

                // Verify function was actually updated in program
                Function updatedFunc = fm.getFunctionAt(thiscallAddr);
                assertNotNull("Function should exist in program", updatedFunc);

                // Verify custom storage is NOT enabled
                assertFalse("Function should NOT have custom storage enabled",
                    updatedFunc.hasCustomVariableStorage());

                // Verify the regular parameter type was changed
                Parameter[] params = updatedFunc.getParameters();
                assertTrue("Should have at least two parameters", params.length >= 2);

                // Find the non-auto parameter (should be second one in this case)
                Parameter regularParam = null;
                for (Parameter param : params) {
                    if (!param.isAutoParameter()) {
                        regularParam = param;
                        break;
                    }
                }

                assertNotNull("Should have a regular parameter", regularParam);
                assertTrue("Regular parameter should be char*",
                    regularParam.getDataType().toString().contains("char"));

            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /**
     * A function that already uses custom storage (as analysis often leaves it)
     * holds each parameter and the return value in storage sized for the old
     * types. A new prototype with wider types must still apply.
     */
    @Test
    public void testWiderTypesOnCustomStorageFunction() throws Exception {
        Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01007000);

        int txId = program.startTransaction("Create custom storage function");
        try {
            Function func = program.getFunctionManager().createFunction("narrow", addr,
                new AddressSet(addr, addr.add(50)), SourceType.USER_DEFINED);
            func.setCustomVariableStorage(true);
            ghidra.program.model.lang.Register al = program.getRegister("AL");
            ghidra.program.model.lang.Register cl = program.getRegister("CL");
            func.setReturn(new ghidra.program.model.data.CharDataType(),
                new ghidra.program.model.listing.VariableStorage(program, al), SourceType.USER_DEFINED);
            func.replaceParameters(
                java.util.List.of(new ghidra.program.model.listing.ParameterImpl("c",
                    new ghidra.program.model.data.CharDataType(), cl, program)),
                Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }

        env.open(program);

        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();

                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01007000",
                        "signature", "unsigned short * download(char * urlParams)"
                    )
                ));

                if (result.isError()) {
                    fail("Tool should not have errors, but got: " +
                        ((TextContent) result.content().get(0)).text());
                }

                Function updated = program.getFunctionManager().getFunctionAt(addr);
                assertEquals("download", updated.getName());
                assertEquals(4, updated.getReturnType().getLength());
                Parameter[] params = updated.getParameters();
                assertEquals(1, params.length);
                assertEquals("urlParams", params[0].getName());
                assertEquals(4, params[0].getDataType().getLength());
                assertEquals("Parameter storage must fit the new type",
                    4, params[0].getVariableStorage().size());
                assertEquals("Return storage must fit the new type",
                    4, updated.getReturn().getVariableStorage().size());
                assertEquals("Parameter stays in the same register family", "ECX",
                    params[0].getVariableStorage().getRegister().getName());
                assertEquals("Return stays in the same register family", "EAX",
                    updated.getReturn().getVariableStorage().getRegister().getName());
                assertTrue(updated.hasCustomVariableStorage());
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /**
     * Models write const-qualified parameters as C does. Ghidra's data types
     * have no const, so the prototype applies without it.
     */
    @Test
    public void testConstQualifiedParameters() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();

                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01002000",
                        "signature", "int copy_name(const char * src, const void *buf, const wchar_t * wide)"
                    )
                ));

                if (result.isError()) {
                    fail("Tool should not have errors, but got: " +
                        ((TextContent) result.content().get(0)).text());
                }

                Function updated = program.getFunctionManager().getFunctionAt(existingFuncAddr);
                assertEquals("copy_name", updated.getName());
                Parameter[] params = updated.getParameters();
                assertEquals(3, params.length);
                assertEquals("char *", params[0].getDataType().getDisplayName());
                assertEquals("void *", params[1].getDataType().getDisplayName());
                assertEquals("wchar_t *", params[2].getDataType().getDisplayName());
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /** Custom storage on the stack keeps its offset and takes the new type's size. */
    @Test
    public void testWiderTypeOnCustomStackStorage() throws Exception {
        Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01007100);

        int txId = program.startTransaction("Create custom stack storage function");
        try {
            Function func = program.getFunctionManager().createFunction("narrow_stack", addr,
                new AddressSet(addr, addr.add(50)), SourceType.USER_DEFINED);
            func.setCustomVariableStorage(true);
            func.replaceParameters(
                java.util.List.of(new ghidra.program.model.listing.ParameterImpl("c",
                    new ghidra.program.model.data.CharDataType(),
                    new ghidra.program.model.listing.VariableStorage(program, 4, 1), program)),
                Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }

        env.open(program);

        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();

                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01007100",
                        "signature", "void narrow_stack(char * text)"
                    )
                ));

                if (result.isError()) {
                    fail("Tool should not have errors, but got: " +
                        ((TextContent) result.content().get(0)).text());
                }

                Function updated = program.getFunctionManager().getFunctionAt(addr);
                ghidra.program.model.listing.VariableStorage storage =
                    updated.getParameters()[0].getVariableStorage();
                assertTrue(storage.isStackStorage());
                assertEquals(4, storage.getStackOffset());
                assertEquals(4, storage.size());
                assertTrue(updated.hasCustomVariableStorage());
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /** Narrower types shrink register storage within the same register family. */
    @Test
    public void testNarrowerTypesOnCustomStorageFunction() throws Exception {
        Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x01007200);

        int txId = program.startTransaction("Create custom storage function");
        try {
            Function func = program.getFunctionManager().createFunction("wide", addr,
                new AddressSet(addr, addr.add(50)), SourceType.USER_DEFINED);
            func.setCustomVariableStorage(true);
            func.setReturn(new ghidra.program.model.data.IntegerDataType(),
                new ghidra.program.model.listing.VariableStorage(program, program.getRegister("EAX")),
                SourceType.USER_DEFINED);
            func.replaceParameters(
                java.util.List.of(new ghidra.program.model.listing.ParameterImpl("n",
                    new ghidra.program.model.data.IntegerDataType(), program.getRegister("ECX"), program)),
                Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }

        env.open(program);

        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();

                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of(
                        "programPath", programPath,
                        "location", "0x01007200",
                        "signature", "char wide(char c)"
                    )
                ));

                if (result.isError()) {
                    fail("Tool should not have errors, but got: " +
                        ((TextContent) result.content().get(0)).text());
                }

                Function updated = program.getFunctionManager().getFunctionAt(addr);
                assertEquals("CL",
                    updated.getParameters()[0].getVariableStorage().getRegister().getName());
                assertEquals("AL", updated.getReturn().getVariableStorage().getRegister().getName());
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /** Recorded failure on older builds: SOCKET and other Win32 typedefs in prototypes. */
    @Test
    public void testWindowsTypesInPrototype() throws Exception {
        String[] signatures = {
            "HMODULE open_session(SOCKET s, DWORD flags)",
            "BOOL __stdcall handler(LPVOID param)",
        };
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                for (String signature : signatures) {
                    CallToolResult result = client.callTool(new CallToolRequest(
                        "set-function-prototype",
                        Map.of("programPath", programPath, "location", "0x01002000",
                            "signature", signature)));
                    if (result.isError()) {
                        fail(signature + ": " + ((TextContent) result.content().get(0)).text());
                    }
                }
                Function updated = program.getFunctionManager().getFunctionAt(existingFuncAddr);
                assertEquals("handler", updated.getName());
                assertEquals("BOOL", updated.getReturnType().getName());
                assertEquals("__stdcall", updated.getCallingConventionName());
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /** Recorded failures: "DWORD WINAPI ..." and "BOOL WINAPI ..." were refused. */
    @Test
    public void testWinapiMacroSetsStdcall() throws Exception {
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of("programPath", programPath, "location", "0x01002000",
                        "signature", "DWORD WINAPI worker_thread(LPVOID param)")));
                String text = ((TextContent) result.content().get(0)).text();
                assertFalse(text, result.isError());
                Function updated = program.getFunctionManager().getFunctionAt(existingFuncAddr);
                assertEquals("worker_thread", updated.getName());
                assertEquals("DWORD", updated.getReturnType().getName());
                assertEquals("__stdcall", updated.getCallingConventionName());
                assertFalse(text, text.contains("callingConventionNote"));
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }

    /** Recorded failure: HINTERNET is in no bundled archive; the error must say what to do. */
    @Test
    public void testUndefinedPrototypeTypeListsSimilarTypes() throws Exception {
        int txId = program.startTransaction("Add a look-alike");
        try {
            program.getDataTypeManager().addDataType(
                new ghidra.program.model.data.StructureDataType("_HINTERNET", 4), null);
        } finally {
            program.endTransaction(txId, true);
        }
        withMcpClient(createMcpTransport(), client -> {
            try {
                client.initialize();
                CallToolResult result = client.callTool(new CallToolRequest(
                    "set-function-prototype",
                    Map.of("programPath", programPath, "location", "0x01002000",
                        "signature", "HINTERNET open_session(int flags)")));
                String text = ((TextContent) result.content().get(0)).text();
                assertTrue(text, result.isError());
                assertTrue(text, text.contains("Undefined type 'HINTERNET'"));
                assertTrue(text, text.contains("parse-c-structure"));
                assertTrue(text, text.contains("similar names: _HINTERNET"));
            } catch (Exception e) {
                fail("Test failed with exception: " + e.getMessage());
            }
        });
    }
}
