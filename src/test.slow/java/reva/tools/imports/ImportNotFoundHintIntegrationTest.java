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
package reva.tools.imports;

import static org.junit.Assert.*;

import java.util.HashMap;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.symbol.SourceType;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import reva.RevaIntegrationTestBase;

/**
 * find-import-references on a name that is not imported: the error names the
 * imports that resemble it (the other of an A/W pair, an Ex form, a decorated
 * name) and the library a name is really imported from.
 */
public class ImportNotFoundHintIntegrationTest extends RevaIntegrationTestBase {

    private String programPath;

    @Before
    public void setUpImports() throws Exception {
        programPath = program.getDomainFile().getPathname();
        int txId = program.startTransaction("Create imports");
        try {
            var externals = program.getExternalManager();
            externals.addExtFunction("KERNEL32.DLL", "CreateFileW", null, SourceType.IMPORTED);
            externals.addExtFunction("SHELL32.DLL", "ShellExecuteExW", null, SourceType.IMPORTED);
            externals.addExtFunction("WS2_32.DLL", "connect", null, SourceType.IMPORTED);
            externals.addExtFunction("libSystem", "_printf", null, SourceType.IMPORTED);
        } finally {
            program.endTransaction(txId, true);
        }
        env.open(program);
    }

    private String errorFor(String importName, String libraryName) throws Exception {
        String[] text = new String[1];
        withMcpClient(createMcpTransport(), client -> {
            client.initialize();
            Map<String, Object> args = new HashMap<>();
            args.put("programPath", programPath);
            args.put("importName", importName);
            if (libraryName != null) {
                args.put("libraryName", libraryName);
            }
            CallToolResult result = client.callTool(new CallToolRequest("find-import-references", args));
            text[0] = ((TextContent) result.content().get(0)).text();
            assertTrue(text[0], result.isError());
        });
        return text[0];
    }

    @Test
    public void otherHalfOfAnAnsiWidePairIsSuggested() throws Exception {
        String text = errorFor("CreateFileA", null);

        assertTrue(text, text.startsWith("Import not found: CreateFileA"));
        assertTrue(text, text.contains("CreateFileW (KERNEL32.DLL)"));
    }

    @Test
    public void extendedFormIsSuggested() throws Exception {
        String text = errorFor("ShellExecuteA", null);

        assertTrue(text, text.contains("ShellExecuteExW (SHELL32.DLL)"));
    }

    @Test
    public void decoratedNameIsSuggested() throws Exception {
        String text = errorFor("printf", null);

        assertTrue(text, text.contains("_printf (libSystem)"));
    }

    @Test
    public void importFromAnotherLibraryIsNamed() throws Exception {
        String text = errorFor("connect", "KERNEL32");

        assertTrue(text, text.startsWith("Import not found: connect in KERNEL32"));
        assertTrue(text, text.contains("connect (WS2_32.DLL)"));
    }

    @Test
    public void nothingSimilarSaysWhereToLook() throws Exception {
        String text = errorFor("Zzqqxxj", null);

        assertTrue(text, text.startsWith("Import not found: Zzqqxxj"));
        assertFalse(text, text.contains("similar"));
        assertTrue(text, text.contains("list-imports"));
    }
}
