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
package reva.tools;

import java.util.ConcurrentModificationException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import ghidra.framework.model.DomainObjectLockedException;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.Msg;
import reva.plugin.FollowMeService;
import reva.util.AddressUtil;
import reva.util.RevaInternalServiceRegistry;
import reva.util.RevaToolLogger;
import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import reva.plugin.RevaProgramManager;
import reva.util.ProgramLookupUtil;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import io.modelcontextprotocol.spec.McpSchema.JsonSchema;

/**
 * Base implementation of the ToolProvider interface.
 * Provides common functionality for all tool providers.
 */
public abstract class AbstractToolProvider implements ToolProvider {
    protected static final ObjectMapper JSON = new ObjectMapper();
    protected final McpSyncServer server;
    protected final List<Tool> registeredTools = new java.util.concurrent.CopyOnWriteArrayList<>();

    /**
     * Constructor
     * @param server The MCP server to register tools with
     */
    public AbstractToolProvider(McpSyncServer server) {
        this.server = server;
    }

    @Override
    public void programOpened(Program program) {
        // Default implementation does nothing
    }

    @Override
    public void programClosed(Program program) {
        // Default implementation does nothing
    }

    @Override
    public void cleanup() {
        // Default implementation does nothing
    }

    @Override
    public void unregisterTools() {
        for (Tool tool : registeredTools) {
            server.removeTool(tool.name());
        }
        registeredTools.clear();
    }

    /**
     * @return the tools this provider has registered (live view, for diagnostics/tests)
     */
    public List<Tool> getRegisteredTools() {
        return registeredTools;
    }

    /**
     * Create a JSON schema for a tool
     * @param properties The schema properties, with property name as key
     * @param required List of required property names
     * @return A JsonSchema object
     */
    protected JsonSchema createSchema(Map<String, Object> properties, List<String> required) {
        // programPath is never required: a missing one resolves to the only open program.
        return new JsonSchema("object", reva.util.SchemaUtil.optionalProgramPath(properties),
            reva.util.SchemaUtil.optionalRequired(required), false, null, null);
    }

    /**
     * Helper method to create an error result
     * @param errorMessage The error message
     * @return CallToolResult with error flag set
     */
    protected McpSchema.CallToolResult createErrorResult(String errorMessage) {
        return McpSchema.CallToolResult.builder()
            .content(List.of(new TextContent(errorMessage)))
            .isError(true)
            .build();
    }

    /**
     * Helper method to create a success result with JSON content
     * @param data The data to serialize as JSON
     * @return CallToolResult with success flag set
     */
    protected McpSchema.CallToolResult createJsonResult(Object data) {
        try {
            return McpSchema.CallToolResult.builder()
                .content(List.of(new TextContent(JSON.writeValueAsString(data))))
                .isError(false)
                .build();
        } catch (JsonProcessingException e) {
            return createErrorResult("Error serializing result to JSON: " + e.getMessage());
        }
    }

    /**
     * Message of a busy result: names the operation that holds the program and
     * tells the caller to wait rather than retry blindly.
     * @param reason why the program cannot take a transaction right now
     * @return the human-readable busy message
     */
    protected String busyMessage(String reason) {
        return "Program is busy: " + reason
            + ". Wait for the in-flight operation to finish, then call this tool again.";
    }

    /**
     * JSON body of a busy result, for callers that report through a result map
     * (background jobs) instead of an MCP result.
     * @param reason why the program cannot take a transaction right now
     * @return an ordered map with {@code busy: true} and the busy message
     */
    protected Map<String, Object> createBusyPayload(String reason) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("busy", true);
        payload.put("error", busyMessage(reason));
        return payload;
    }

    /**
     * Create an error result for a write call that found the program busy after
     * waiting. Error results here are plain text, so the JSON object is the text
     * itself: a caller can detect {@code "busy": true} and wait instead of
     * treating it as an unrecoverable tool failure.
     * @param reason why the program cannot take a transaction right now
     * @return CallToolResult with error flag set and the busy JSON as its text
     */
    protected McpSchema.CallToolResult createBusyResult(String reason) {
        try {
            return createErrorResult(JSON.writeValueAsString(createBusyPayload(reason)));
        }
        catch (JsonProcessingException e) {
            return createErrorResult(busyMessage(reason));
        }
    }

    /**
     * Wait up to the default deadline (30 s) for the program to accept a
     * database modification. {@link #beginTransaction} uses this; a call site
     * that manages its own transaction without one uses it directly.
     * @param program the program to modify
     * @return the last availability outcome: modifiable, or still busy
     */
    protected DatabaseAvailability.WaitOutcome awaitModifiable(Program program) {
        return DatabaseAvailability.awaitModifiable(program);
    }

    /**
     * Wait for the program to become modifiable, then open a transaction.
     * <p>Two write races survive the wait and are reported as busy as well: a
     * save operation holding the program lock ({@link DomainObjectLockedException}
     * is only observable by attempting the transaction) and another writer
     * opening a transaction between the wait and the call. Never call this from
     * inside an open transaction — entries do not nest, they join one unit.
     * @param program the program to modify
     * @param description transaction description, shown in the undo stack
     * @return the open transaction id, or the reason the program is busy
     */
    protected TransactionStart beginTransaction(Program program, String description) {
        DatabaseAvailability.WaitOutcome outcome = awaitModifiable(program);
        if (!outcome.modifiable()) {
            return new TransactionStart(-1, outcome.reason());
        }
        try {
            return new TransactionStart(program.startTransaction(description), null);
        }
        catch (DomainObjectLockedException e) {
            return new TransactionStart(-1, "a save operation holds the program lock");
        }
        catch (ConcurrentModificationException e) {
            return new TransactionStart(-1, "another writer opened a transaction concurrently");
        }
    }

    /**
     * Outcome of {@link #beginTransaction}: either an open transaction id or the
     * reason the program is busy.
     * @param id the id to pass to {@code endTransaction}; -1 when busy
     * @param reason why the program is busy, or null when the transaction opened
     */
    protected record TransactionStart(int id, String reason) {
        /**
         * Whether a transaction was opened.
         * @return true if {@link #id} is usable
         */
        public boolean started() {
            return reason == null;
        }
    }

    /**
     * Tell the caller about names it used that are no longer current.
     *
     * A model keeps using the name it read before a rename, while decompilation
     * and cross references now show the new one. A successful JSON object result
     * gains a {@code renamed} array of {asked, nowNamed, address}; any other
     * result gains a text block saying the same.
     */
    static McpSchema.CallToolResult withStaleNames(McpSchema.CallToolResult result,
            List<AddressUtil.StaleName> staleNames) {
        if (result == null || staleNames.isEmpty()) {
            return result;
        }
        List<McpSchema.Content> content = new java.util.ArrayList<>(result.content());
        boolean isError = Boolean.TRUE.equals(result.isError());
        if (!isError && !content.isEmpty() && content.get(0) instanceof TextContent first) {
            try {
                com.fasterxml.jackson.databind.JsonNode parsed = JSON.readTree(first.text());
                if (parsed != null && parsed.isObject() && !parsed.has("renamed")) {
                    ((com.fasterxml.jackson.databind.node.ObjectNode) parsed)
                        .set("renamed", JSON.valueToTree(staleNames));
                    content.set(0, new TextContent(JSON.writeValueAsString(parsed)));
                    return McpSchema.CallToolResult.builder().content(content).isError(false).build();
                }
            } catch (JsonProcessingException e) {
                // not JSON: fall through to a text note
            }
        }
        StringBuilder note = new StringBuilder("Note:");
        for (AddressUtil.StaleName stale : staleNames) {
            note.append(" ").append(stale.asked()).append(" is now named ").append(stale.nowNamed())
                .append(" (").append(stale.address()).append(").");
        }
        content.add(new TextContent(note.toString()));
        return McpSchema.CallToolResult.builder().content(content).isError(isError).build();
    }

    /**
     * Register a tool with the MCP server
     * @param tool The tool to register
     * @param handler The handler function for the tool
     */
    protected void registerTool(Tool tool, java.util.function.BiFunction<io.modelcontextprotocol.server.McpSyncServerExchange, CallToolRequest, McpSchema.CallToolResult> handler) {
        // Wrap the handler with safe execution and logging
        java.util.function.BiFunction<io.modelcontextprotocol.server.McpSyncServerExchange, CallToolRequest, McpSchema.CallToolResult> safeHandler =
            (exchange, request) -> {
                String requestId = RevaToolLogger.generateRequestId();
                long startTime = System.currentTimeMillis();

                // Log request
                RevaToolLogger.logRequest(tool.name(), requestId, request.arguments());

                // Log to Ghidra's application log for correlation
                Msg.debug(AbstractToolProvider.class, String.format("[ReVa:%s] Tool call: %s",
                    requestId, tool.name()));

                try {
                    AddressUtil.takeStaleNames(); // nothing left over from an earlier call
                    McpSchema.CallToolResult result =
                        withStaleNames(handler.apply(exchange, request), AddressUtil.takeStaleNames());

                    // Log response
                    long durationMs = System.currentTimeMillis() - startTime;
                    RevaToolLogger.logResponse(tool.name(), requestId, durationMs,
                        result != null && result.isError(), result);

                    // Log completion to Ghidra's application log
                    Msg.debug(AbstractToolProvider.class, String.format("[ReVa:%s] Tool completed: %s (%dms)",
                        requestId, tool.name(), durationMs));

                    return result;
                } catch (IllegalArgumentException e) {
                    long durationMs = System.currentTimeMillis() - startTime;
                    RevaToolLogger.logError(tool.name(), requestId, durationMs, e.getMessage());
                    Msg.debug(AbstractToolProvider.class, String.format("[ReVa:%s] Tool error: %s - %s (%dms)",
                        requestId, tool.name(), e.getMessage(), durationMs));
                    return withStaleNames(createErrorResult(e.getMessage()), AddressUtil.takeStaleNames());
                } catch (ProgramValidationException e) {
                    long durationMs = System.currentTimeMillis() - startTime;
                    RevaToolLogger.logError(tool.name(), requestId, durationMs, e.getMessage());
                    Msg.debug(AbstractToolProvider.class, String.format("[ReVa:%s] Tool error: %s - %s (%dms)",
                        requestId, tool.name(), e.getMessage(), durationMs));
                    return withStaleNames(createErrorResult(e.getMessage()), AddressUtil.takeStaleNames());
                } catch (Exception e) {
                    long durationMs = System.currentTimeMillis() - startTime;
                    RevaToolLogger.logError(tool.name(), requestId, durationMs, e.getMessage());
                    Msg.error(AbstractToolProvider.class, String.format("[ReVa:%s] Tool failed: %s (%dms)",
                        requestId, tool.name(), durationMs), e);
                    return withStaleNames(createErrorResult("Tool execution failed: " + e.getMessage()),
                        AddressUtil.takeStaleNames());
                }
            };

        SyncToolSpecification toolSpec = SyncToolSpecification.builder()
            .tool(tool)
            .callHandler(safeHandler)
            .build();
        server.addTool(toolSpec);
        registeredTools.add(tool);
        logInfo("Registered tool: " + tool.name());
    }

    /**
     * Log an error message
     * @param message The message to log
     */
    protected void logError(String message) {
        Msg.error(this, message);
    }

    /**
     * Log an error message with an exception
     * @param message The message to log
     * @param e The exception that caused the error
     */
    protected void logError(String message, Exception e) {
        Msg.error(this, message, e);
    }

    /**
     * Log an informational message
     * @param message The message to log
     */
    protected void logInfo(String message) {
        Msg.info(this, message);
    }

    /**
     * Get a required string parameter from CallToolRequest
     * @param request The CallToolRequest
     * @param key The parameter key
     * @return The string value
     * @throws IllegalArgumentException if the parameter is missing
     */
    protected String getString(CallToolRequest request, String key) {
        return getString(request.arguments(), key);
    }

    /**
     * Get a required string parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @return The string value
     * @throws IllegalArgumentException if the parameter is missing
     */
    protected String getString(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        // Convert non-string values to string for flexibility
        return value.toString();
    }

    /**
     * Get an optional string parameter from CallToolRequest
     * @param request The CallToolRequest
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The string value or default
     */
    protected String getOptionalString(CallToolRequest request, String key, String defaultValue) {
        return getOptionalString(request.arguments(), key, defaultValue);
    }

    /**
     * Get an optional string parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The string value or default
     */
    protected String getOptionalString(Map<String, Object> args, String key, String defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        // Convert non-string values to string for flexibility
        return value.toString();
    }

    /**
     * Get a required integer parameter from CallToolRequest
     * @param request The CallToolRequest
     * @param key The parameter key
     * @return The integer value
     * @throws IllegalArgumentException if the parameter is missing or not a number
     */
    protected int getInt(CallToolRequest request, String key) {
        return getInt(request.arguments(), key);
    }

    /**
     * Get a required integer parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @return The integer value
     * @throws IllegalArgumentException if the parameter is missing or not a number
     */
    protected int getInt(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        // Try to parse string representations of numbers
        if (value instanceof String) {
            try {
                return Integer.parseInt((String) value);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Parameter '" + key + "' must be a number, got: " + value);
            }
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a number");
    }

    /**
     * Get an optional integer parameter from CallToolRequest
     * @param request The CallToolRequest
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The integer value or default
     */
    protected int getOptionalInt(CallToolRequest request, String key, int defaultValue) {
        return getOptionalInt(request.arguments(), key, defaultValue);
    }

    /**
     * Get an optional integer parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The integer value or default
     */
    protected int getOptionalInt(Map<String, Object> args, String key, int defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        // Try to parse string representations of numbers
        if (value instanceof String) {
            try {
                return Integer.parseInt((String) value);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Parameter '" + key + "' must be a number, got: " + value);
            }
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a number");
    }

    /**
     * Get an optional double parameter from CallToolRequest
     * @param request The CallToolRequest
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The double value or default
     */
    protected double getOptionalDouble(CallToolRequest request, String key, double defaultValue) {
        return getOptionalDouble(request.arguments(), key, defaultValue);
    }

    /**
     * Get an optional double parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The double value or default
     */
    protected double getOptionalDouble(Map<String, Object> args, String key, double defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Number) {
            return ((Number) value).doubleValue();
        }
        // Try to parse string representations of numbers
        if (value instanceof String) {
            try {
                return Double.parseDouble((String) value);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Parameter '" + key + "' must be a number, got: " + value);
            }
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a number");
    }

    /**
     * Get an optional integer parameter from arguments that can be null.
     * Unlike getOptionalInt(), this method can return null when the parameter is not provided
     * or when explicitly set to null, allowing distinction between "not provided" and "provided with default".
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present (can be null)
     * @return The Integer value, default, or null
     */
    protected Integer getOptionalInteger(Map<String, Object> args, String key, Integer defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        // Try to parse string representations of numbers
        if (value instanceof String) {
            try {
                return Integer.parseInt((String) value);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Parameter '" + key + "' must be a number, got: " + value);
            }
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a number");
    }

    /**
     * Get a required boolean parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @return The boolean value
     * @throws IllegalArgumentException if the parameter is missing or not a valid boolean
     */
    protected boolean getBoolean(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        if (value instanceof Boolean) {
            return (Boolean) value;
        }
        // Handle string representations of booleans
        if (value instanceof String) {
            String strValue = ((String) value).toLowerCase();
            if ("true".equals(strValue)) {
                return true;
            } else if ("false".equals(strValue)) {
                return false;
            }
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a boolean or 'true'/'false' string");
    }

    /**
     * Get an optional boolean parameter from CallToolRequest
     * @param request The CallToolRequest
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The boolean value or default
     */
    protected boolean getOptionalBoolean(CallToolRequest request, String key, boolean defaultValue) {
        return getOptionalBoolean(request.arguments(), key, defaultValue);
    }

    /**
     * Get an optional boolean parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The boolean value or default
     */
    protected boolean getOptionalBoolean(Map<String, Object> args, String key, boolean defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Boolean) {
            return (Boolean) value;
        }
        // Handle string representations of booleans
        if (value instanceof String) {
            String strValue = ((String) value).toLowerCase();
            if ("true".equals(strValue)) {
                return true;
            } else if ("false".equals(strValue)) {
                return false;
            }
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a boolean or 'true'/'false' string");
    }

    /**
     * Get an optional map parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The map value or default
     */
    @SuppressWarnings("unchecked")
    protected Map<String, Object> getOptionalMap(Map<String, Object> args, String key, Map<String, Object> defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Map) {
            return (Map<String, Object>) value;
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be an object");
    }

    /**
     * Get a required list parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @return The list value
     * @throws IllegalArgumentException if the parameter is missing or not a list
     */
    @SuppressWarnings("unchecked")
    protected List<String> getStringList(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        if (value instanceof List) {
            return (List<String>) value;
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a list");
    }

    /**
     * Get an optional list parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The list value or default
     */
    @SuppressWarnings("unchecked")
    protected List<String> getOptionalStringList(Map<String, Object> args, String key, List<String> defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof List) {
            return (List<String>) value;
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be a list");
    }

    /**
     * Get a required string map parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @return The map value
     * @throws IllegalArgumentException if the parameter is missing or not a map
     */
    @SuppressWarnings("unchecked")
    protected Map<String, String> getStringMap(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Missing required parameter: " + key);
        }
        if (value instanceof Map) {
            return (Map<String, String>) value;
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be an object");
    }

    /**
     * Get an optional string map parameter from arguments
     * @param args The arguments map
     * @param key The parameter key
     * @param defaultValue The default value if not present
     * @return The map value or default
     */
    @SuppressWarnings("unchecked")
    protected Map<String, String> getOptionalStringMap(Map<String, Object> args, String key, Map<String, String> defaultValue) {
        Object value = args.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Map) {
            return (Map<String, String>) value;
        }
        throw new IllegalArgumentException("Parameter '" + key + "' must be an object");
    }

    /**
     * Get a validated program by path. This method ensures the program exists and is in a valid state.
     * Uses ProgramLookupUtil for consistent error messages with helpful suggestions.
     * @param programPath The path to the program
     * @return A valid Program object
     * @throws ProgramValidationException if the program is not found, invalid, or in an invalid state
     */
    protected Program getValidatedProgram(String programPath) throws ProgramValidationException {
        return ProgramLookupUtil.getValidatedProgram(programPath);
    }

    /**
     * Get a validated program from MCP CallToolRequest. Handles parameter extraction and validation in one call.
     * @param request The CallToolRequest from MCP tool call
     * @return A valid Program object
     * @throws IllegalArgumentException if programPath parameter is missing or invalid
     * @throws ProgramValidationException if the program is not found, invalid, or in an invalid state
     */
    protected Program getProgramFromArgs(CallToolRequest request) throws IllegalArgumentException, ProgramValidationException {
        return getProgramFromArgs(request.arguments());
    }

    /**
     * Get a validated program from MCP arguments. Handles parameter extraction and validation in one call.
     * @param args The arguments map from MCP tool call
     * @return A valid Program object
     * @throws IllegalArgumentException if programPath parameter is missing or invalid
     * @throws ProgramValidationException if the program is not found, invalid, or in an invalid state
     */
    protected Program getProgramFromArgs(Map<String, Object> args) throws IllegalArgumentException, ProgramValidationException {
        // A missing programPath resolves to the only open program (or errors, listing them).
        Object value = args == null ? null : args.get("programPath");
        return getValidatedProgram(value == null ? null : value.toString());
    }


    /**
     * Simple record to hold pagination parameters
     */
    protected record PaginationParams(int startIndex, int maxCount) {}

    /**
     * Get pagination parameters from CallToolRequest with common defaults
     * @param request The CallToolRequest
     * @param defaultMaxCount Default maximum count (varies by tool type)
     * @return PaginationParams object
     */
    protected PaginationParams getPaginationParams(CallToolRequest request, int defaultMaxCount) {
        int startIndex = getOptionalInt(request, "startIndex", 0);
        int maxCount = getOptionalInt(request, "maxCount", defaultMaxCount);
        return new PaginationParams(startIndex, maxCount);
    }

    /**
     * Get pagination parameters from arguments with common defaults
     * @param args The arguments map
     * @param defaultMaxCount Default maximum count (varies by tool type)
     * @return PaginationParams object
     */
    protected PaginationParams getPaginationParams(Map<String, Object> args, int defaultMaxCount) {
        int startIndex = getOptionalInt(args, "startIndex", 0);
        int maxCount = getOptionalInt(args, "maxCount", defaultMaxCount);
        return new PaginationParams(startIndex, maxCount);
    }

    /**
     * Get pagination parameters from CallToolRequest with standard default (100)
     * @param request The CallToolRequest
     * @return PaginationParams object
     */
    protected PaginationParams getPaginationParams(CallToolRequest request) {
        return getPaginationParams(request, 100);
    }

    /**
     * Get pagination parameters from arguments with standard default (100)
     * @param args The arguments map
     * @return PaginationParams object
     */
    protected PaginationParams getPaginationParams(Map<String, Object> args) {
        return getPaginationParams(args, 100);
    }

    /**
     * Build the standard pagination envelope. Mirrors the hand-rolled
     * paginationInfo maps previously duplicated across providers
     * (startIndex, requestedCount, actualCount, nextStartIndex,
     * totalProcessed, &lt;dataKey&gt;).
     *
     * @param params         the pagination request (startIndex, maxCount)
     * @param dataKey        JSON key under which to place the returned page
     * @param page           the items in this page
     * @param totalProcessed number of items scanned to produce this page
     * @return an ordered map ready for createJsonResult(...)
     */
    protected static Map<String, Object> paginationResult(PaginationParams params,
            String dataKey, java.util.List<?> page, int totalProcessed) {
        Map<String, Object> info = new java.util.LinkedHashMap<>();
        info.put("startIndex", params.startIndex());
        info.put("requestedCount", params.maxCount());
        info.put("actualCount", page.size());
        info.put("nextStartIndex", params.startIndex() + page.size());
        info.put("totalProcessed", totalProcessed);
        info.put(dataKey, page);
        return info;
    }

    /**
     * Get and resolve an address from MCP CallToolRequest
     * @param request The CallToolRequest
     * @param program The program to resolve the address in
     * @param addressKey The key for the address parameter (usually "addressOrSymbol")
     * @return Resolved Address object
     * @throws IllegalArgumentException if address parameter is missing or address cannot be resolved
     */
    protected Address getAddressFromArgs(CallToolRequest request, Program program, String addressKey) throws IllegalArgumentException {
        return getAddressFromArgs(request.arguments(), program, addressKey);
    }

    /**
     * Get and resolve an address from MCP arguments
     * @param args The arguments map
     * @param program The program to resolve the address in
     * @param addressKey The key for the address parameter (usually "addressOrSymbol")
     * @return Resolved Address object
     * @throws IllegalArgumentException if address parameter is missing or address cannot be resolved
     */
    protected Address getAddressFromArgs(Map<String, Object> args, Program program, String addressKey) throws IllegalArgumentException {
        String addressString = getString(args, addressKey);
        Address address = AddressUtil.resolveAddressOrSymbol(program, addressString);
        if (address == null) {
            throw new IllegalArgumentException("Invalid address or symbol: " + addressString + "." +
                AddressUtil.formerNameHint(program, addressString));
        }
        return address;
    }

    /**
     * Get and resolve an address from MCP arguments using standard "address" key
     * @param args The arguments map
     * @param program The program to resolve the address in
     * @return Resolved Address object
     * @throws IllegalArgumentException if address parameter is missing or address cannot be resolved
     */
    protected Address getAddressFromArgs(Map<String, Object> args, Program program) throws IllegalArgumentException {
        return getAddressFromArgs(args, program, "address");
    }

    /**
     * Helper method to get a function from arguments by name or address
     * @param args The arguments map
     * @param program The program to search in
     * @param paramName The parameter name containing the function name or address
     * @return The resolved function
     * @throws IllegalArgumentException if the function cannot be found
     */
    protected Function getFunctionFromArgs(Map<String, Object> args, Program program, String paramName) throws IllegalArgumentException {
        String functionNameOrAddress = getString(args, paramName);
        if (functionNameOrAddress == null) {
            throw new IllegalArgumentException("No " + paramName + " provided");
        }

        Function function = null;

        // First try to resolve as address or symbol
        Address address = AddressUtil.resolveAddressOrSymbol(program, functionNameOrAddress);
        if (address != null) {
            // Get the containing function for this address
            function = AddressUtil.getContainingFunction(program, address);
        }

        // If not found by address, try by function name
        if (function == null) {
            FunctionManager functionManager = program.getFunctionManager();

            // First try an exact match
            FunctionIterator functions = functionManager.getFunctions(true);
            while (functions.hasNext()) {
                Function f = functions.next();
                if (f.getName().equals(functionNameOrAddress)) {
                    function = f;
                    break;
                }
            }

            // If no exact match, try case-insensitive
            if (function == null) {
                functions = functionManager.getFunctions(true);
                while (functions.hasNext()) {
                    Function f = functions.next();
                    if (f.getName().equalsIgnoreCase(functionNameOrAddress)) {
                        function = f;
                        break;
                    }
                }
            }
        }

        if (function == null) {
            throw new IllegalArgumentException("Function not found: " + functionNameOrAddress + "." +
                AddressUtil.missingDefaultFunctionHint(program, functionNameOrAddress) +
                AddressUtil.formerNameHint(program, functionNameOrAddress));
        }

        return function;
    }

    /**
     * Helper method to get a function from arguments by name or address (using default parameter name)
     * @param args The arguments map
     * @param program The program to search in
     * @return The resolved function
     * @throws IllegalArgumentException if the function cannot be found
     */
    protected Function getFunctionFromArgs(Map<String, Object> args, Program program) throws IllegalArgumentException {
        return getFunctionFromArgs(args, program, "functionNameOrAddress");
    }

    /**
     * Helper method to resolve a symbol name to an address
     * @param args The arguments map
     * @param program The program to search in
     * @param paramName The parameter name containing the symbol name
     * @return The resolved address from the symbol
     * @throws IllegalArgumentException if the symbol cannot be found
     */
    protected Address getAddressFromSymbolArgs(Map<String, Object> args, Program program, String paramName) throws IllegalArgumentException {
        String symbolName = getString(args, paramName);
        if (symbolName == null) {
            throw new IllegalArgumentException("No " + paramName + " provided");
        }

        // Find the symbol
        SymbolTable symbolTable = program.getSymbolTable();
        List<Symbol> symbols = symbolTable.getLabelOrFunctionSymbols(symbolName, null);

        if (symbols.isEmpty()) {
            throw new IllegalArgumentException("Symbol not found: " + symbolName);
        }

        // Use the first matching symbol's address
        Symbol symbol = symbols.get(0);
        return symbol.getAddress();
    }

    /**
     * Helper method to resolve a symbol name to an address (using default parameter name)
     * @param args The arguments map
     * @param program The program to search in
     * @return The resolved address from the symbol
     * @throws IllegalArgumentException if the symbol cannot be found
     */
    protected Address getAddressFromSymbolArgs(Map<String, Object> args, Program program) throws IllegalArgumentException {
        return getAddressFromSymbolArgs(args, program, "symbolName");
    }

    /**
     * Progress-emitting long-poll primitive shared by all four wait loops:
     * {@code analyze-program}, {@code analysis-status}, {@code awaitDiffJob} (create/transfer/add-correlator),
     * and {@code diff-status}. Holds the request open up to {@code waitSeconds}, sleeping 250 ms per tick.
     * On each tick, if the client supplied a {@code progressToken}, emits one MCP progress notification
     * (fraction 0.5/1.0, message = latest log line or status name) — this (a) drives the client's progress
     * UI and (b) resets the client's idle/tool-call timeout so long waits survive. Returns immediately
     * when {@code isTerminal} returns true. Swallows notification failures so they never break the tool.
     *
     * <p>Callers are responsible for emitting a final completion notification when the job finishes and
     * for building the response; this method only performs the wait.
     *
     * @param exchange      the MCP exchange (may be null in tests/headless; progress is skipped)
     * @param request       the current tool request; checked for {@code progressToken}
     * @param waitSeconds   maximum seconds to wait (0 = return immediately without sleeping)
     * @param isTerminal    supplier that returns {@code true} when the job has reached a terminal state
     * @param latestMessage supplier for the current activity message (e.g. latest log line); may return null
     */
    protected void awaitWithProgress(McpSyncServerExchange exchange, CallToolRequest request,
            int waitSeconds, BooleanSupplier isTerminal, Supplier<String> latestMessage) {
        Object progressToken = request.progressToken();
        boolean emitProgress = progressToken != null && exchange != null;

        long deadline = System.currentTimeMillis() + (long) waitSeconds * 1000L;
        while (!isTerminal.getAsBoolean() && System.currentTimeMillis() < deadline) {
            if (emitProgress) {
                try {
                    String msg = latestMessage.get();
                    if (msg == null || msg.isBlank()) {
                        msg = "running";
                    }
                    exchange.progressNotification(new McpSchema.ProgressNotification(
                        progressToken, 0.5, 1.0, msg));
                } catch (Exception ignore) {
                    // A progress-notification failure must never break the tool.
                }
            }
            try {
                Thread.sleep(250L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    /**
     * Hint that the tool is about to read program state at {@code address}. If
     * the user has Follow Me mode enabled in the GUI, the active CodeBrowser
     * navigates here. No-op in headless and stdio modes (the service is not
     * registered).
     * @param program the program containing the address (may be null — call is skipped)
     * @param address the address that was read (may be null — call is skipped)
     */
    protected void followRead(Program program, Address address) {
        follow(program, address, FollowMeService.Kind.READ);
    }

    /**
     * Hint that the tool is about to modify program state at {@code address}. If
     * the user has Follow Me mode enabled in the GUI, the active CodeBrowser
     * navigates here. No-op in headless and stdio modes (the service is not
     * registered).
     * @param program the program containing the address (may be null — call is skipped)
     * @param address the address that was modified (may be null — call is skipped)
     */
    protected void followWrite(Program program, Address address) {
        follow(program, address, FollowMeService.Kind.WRITE);
    }

    private void follow(Program program, Address address, FollowMeService.Kind kind) {
        FollowMeService service = RevaInternalServiceRegistry.getService(FollowMeService.class);
        if (service != null) {
            service.follow(program, address, kind);
        }
    }
}
