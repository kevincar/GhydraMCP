package eu.starsong.ghidra.endpoints;

import com.google.gson.JsonObject;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.starsong.ghidra.api.ResponseBuilder;
import eu.starsong.ghidra.model.FunctionInfo;
import eu.starsong.ghidra.util.DecompilerCache;
import eu.starsong.ghidra.util.GhidraSwing;
import eu.starsong.ghidra.util.GhidraUtil;
import eu.starsong.ghidra.util.HttpUtil;
import eu.starsong.ghidra.util.TransactionHelper;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/**
 * Endpoints for managing functions within a program.
 * Implements the /functions endpoints with HATEOAS pattern.
 */
public class FunctionEndpoints extends AbstractEndpoint {

    private static final int DEFAULT_DECOMPILATION_TIMEOUT_SECONDS =
        Integer.getInteger("ghidra.mcp.decompile.timeout", 1200);

    private PluginTool tool;

    public FunctionEndpoints(Program program, int port) {
        super(program, port);
    }

    public FunctionEndpoints(Program program, int port, PluginTool tool) {
        super(program, port);
        this.tool = tool;
    }

    public FunctionEndpoints(Program program, int port, PluginTool tool, DecompilerCache cache) {
        super(program, port, cache);
        this.tool = tool;
    }
    
    @Override
    protected PluginTool getTool() {
        return tool;
    }

    @Override
    public void registerEndpoints(HttpServer server) {
        // Register endpoints in order from most specific to least specific to ensure proper URL path matching
        // Use safeHandler wrapper to catch StackOverflowError and other critical errors

        // Specifically handle sub-resource endpoints first (these are the most specific)
        server.createContext("/functions/by-name/", HttpUtil.safeHandler(this::handleFunctionByName, port));

        // Then handle address-based endpoints with clear pattern matching
        server.createContext("/functions/", HttpUtil.safeHandler(this::handleFunctionByAddress, port));

        // Base endpoint last as it's least specific
        server.createContext("/functions", HttpUtil.safeHandler(this::handleFunctions, port));

        // Register function-specific endpoints
        registerAdditionalEndpoints(server);
    }
    
    /**
     * Register additional convenience endpoints
     */
    private void registerAdditionalEndpoints(HttpServer server) {
        // NOTE: The /function endpoint is already registered in ProgramEndpoints
        // We don't register it here to avoid duplicating functionality
    }
    
    /**
     * Handle requests to the /functions/{address} endpoint
     */
    private void handleFunctionByAddress(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            
            // Check if this is the base endpoint
            if (path.equals("/functions") || path.equals("/functions/")) {
                handleFunctions(exchange);
                return;
            }
            
            // Get the current program
            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
                return;
            }

            // Extract function address from path
            String functionAddress = path.substring("/functions/".length());
            
            // Check for nested resources
            if (functionAddress.contains("/")) {
                String resource = functionAddress.substring(functionAddress.indexOf('/') + 1);
                functionAddress = functionAddress.substring(0, functionAddress.indexOf('/'));
                handleFunctionResource(exchange, functionAddress, resource);
                return;
            }
            
            Function function = findFunctionByAddress(functionAddress);
            if (function == null) {
                sendErrorResponse(exchange, 404, "Function not found at address: " + functionAddress, "FUNCTION_NOT_FOUND");
                return;
            }
            
            String method = exchange.getRequestMethod();
            
            if ("GET".equals(method)) {
                // Get function details using RESTful response structure
                FunctionInfo info = buildFunctionInfo(function);
                
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(info);
                
                // Add HATEOAS links
                String baseUrl = "/functions/" + functionAddress;
                builder.addLink("self", baseUrl);
                builder.addLink("program", "/program");
                builder.addLink("decompile", baseUrl + "/decompile");
                builder.addLink("disassembly", baseUrl + "/disassembly");
                builder.addLink("variables", baseUrl + "/variables");
                builder.addLink("by_name", "/functions/by-name/" + function.getName());
                
                // Add xrefs links
                builder.addLink("xrefs_to", "/xrefs?to_addr=" + function.getEntryPoint());
                builder.addLink("xrefs_from", "/xrefs?from_addr=" + function.getEntryPoint());
                
                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunctionRESTful(exchange, function);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunctionRESTful(exchange, function);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions/{address} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }
    
    /**
     * Handle requests to the /functions/by-name/{name} endpoint
     */
    private void handleFunctionByName(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            
            // Extract function name from path (only supporting new format)
            String functionName = path.substring("/functions/by-name/".length());
            
            // Check for nested resources
            if (functionName.contains("/")) {
                String resource = functionName.substring(functionName.indexOf('/') + 1);
                functionName = functionName.substring(0, functionName.indexOf('/'));
                handleFunctionResource(exchange, functionName, resource);
                return;
            }
            
            Function function = findFunctionByName(functionName);
            if (function == null) {
                sendErrorResponse(exchange, 404, "Function not found with name: " + functionName, "FUNCTION_NOT_FOUND");
                return;
            }
            
            String method = exchange.getRequestMethod();
            
            if ("GET".equals(method)) {
                // Get function details using RESTful response structure
                FunctionInfo info = buildFunctionInfo(function);
                
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(info);
                
                // Add HATEOAS links
                builder.addLink("self", "/functions/by-name/" + functionName);
                builder.addLink("program", "/program");
                builder.addLink("by_address", "/functions/" + function.getEntryPoint());
                builder.addLink("decompile", "/functions/" + function.getEntryPoint() + "/decompile");
                builder.addLink("disassembly", "/functions/" + function.getEntryPoint() + "/disassembly");
                builder.addLink("variables", "/functions/by-name/" + functionName + "/variables");
                
                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunctionRESTful(exchange, function);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunctionRESTful(exchange, function);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /programs/current/functions/by-name/{name} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }
    
    /**
     * Handle requests to all functions within the current program
     */
    private void handleProgramFunctions(HttpExchange exchange) throws IOException {
        try {
            if ("GET".equals(exchange.getRequestMethod())) {
                Map<String, String> params = parseQueryParams(exchange);
                int offset = parseIntOrDefault(params.get("offset"), 0);
                int limit = parseIntOrDefault(params.get("limit"), 100);
                String nameFilter = params.get("name");
                String nameContainsFilter = params.get("name_contains");
                String nameRegexFilter = params.get("name_matches_regex");
                String addrFilter = params.get("addr");
                
                Program program = getCurrentProgram();
                if (program == null) {
                    sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
                    return;
                }
                
                List<Map<String, Object>> functions = new ArrayList<>();
                
                // Get all functions
                for (Function f : program.getFunctionManager().getFunctions(true)) {
                    // Apply filters
                    if (nameFilter != null && !f.getName().equals(nameFilter)) {
                        continue;
                    }
                    
                    if (nameContainsFilter != null && !f.getName().toLowerCase().contains(nameContainsFilter.toLowerCase())) {
                        continue;
                    }
                    
                    if (nameRegexFilter != null && !java.util.regex.Pattern.compile(nameRegexFilter).matcher(f.getName()).find()) {
                        continue;
                    }

                    if (addrFilter != null && !f.getEntryPoint().toString().equals(addrFilter)) {
                        continue;
                    }
                    
                    Map<String, Object> func = new HashMap<>();
                    func.put("name", f.getName());
                    func.put("address", f.getEntryPoint().toString());
                    
                    // Add HATEOAS links
                    Map<String, Object> links = new HashMap<>();
                    Map<String, String> selfLink = new HashMap<>();
                    selfLink.put("href", "/programs/current/functions/" + f.getEntryPoint());
                    links.put("self", selfLink);
                    
                    Map<String, String> byNameLink = new HashMap<>();
                    byNameLink.put("href", "/programs/current/functions/by-name/" + f.getName());
                    links.put("by_name", byNameLink);
                    
                    Map<String, String> decompileLink = new HashMap<>();
                    decompileLink.put("href", "/programs/current/functions/" + f.getEntryPoint() + "/decompile");
                    links.put("decompile", decompileLink);
                    
                    func.put("_links", links);
                    
                    functions.add(func);
                }
                
                // Apply pagination
                int endIndex = Math.min(functions.size(), offset + limit);
                List<Map<String, Object>> paginatedFunctions = offset < functions.size() 
                    ? functions.subList(offset, endIndex) 
                    : new ArrayList<>();
                
                // Build response with pagination links
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(paginatedFunctions);
                
                // Add pagination metadata
                Map<String, Object> metadata = new HashMap<>();
                metadata.put("size", functions.size());
                metadata.put("offset", offset);
                metadata.put("limit", limit);
                builder.metadata(metadata);
                
                // Add query parameters for self link
                StringBuilder queryParams = new StringBuilder();
                if (nameFilter != null) {
                    queryParams.append("name=").append(nameFilter).append("&");
                }
                if (nameContainsFilter != null) {
                    queryParams.append("name_contains=").append(nameContainsFilter).append("&");
                }
                if (nameRegexFilter != null) {
                    queryParams.append("name_matches_regex=").append(nameRegexFilter).append("&");
                }
                if (addrFilter != null) {
                    queryParams.append("addr=").append(addrFilter).append("&");
                }
                
                String queryString = queryParams.toString();
                
                // Add HATEOAS links
                builder.addLink("self", "/programs/current/functions?" + queryString + "offset=" + offset + "&limit=" + limit);
                builder.addLink("program", "/programs/current");
                
                // Add next/prev links if applicable
                if (endIndex < functions.size()) {
                    builder.addLink("next", "/programs/current/functions?" + queryString + "offset=" + endIndex + "&limit=" + limit);
                }
                
                if (offset > 0) {
                    int prevOffset = Math.max(0, offset - limit);
                    builder.addLink("prev", "/programs/current/functions?" + queryString + "offset=" + prevOffset + "&limit=" + limit);
                }
                
                // Add link to create a new function
                builder.addLink("create", "/programs/current/functions", "POST");
                
                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("POST".equals(exchange.getRequestMethod())) {
                // Create a new function
                handleCreateFunctionRESTful(exchange);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /programs/current/functions endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }
    
    /**
     * Handle requests to function resources like /programs/current/functions/{address}/decompile
     */
    private void handleFunctionResourceRESTful(HttpExchange exchange, String functionAddress, String resource) throws IOException {
        Function function = findFunctionByAddress(functionAddress);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found at address: " + functionAddress, "FUNCTION_NOT_FOUND");
            return;
        }
        
        if (resource.equals("decompile")) {
            handleDecompileFunction(exchange, function);
        } else if (resource.equals("disassembly")) {
            handleDisassembleFunction(exchange, function);
        } else if (resource.equals("variables")) {
            handleFunctionVariables(exchange, function);
        } else {
            sendErrorResponse(exchange, 404, "Function resource not found: " + resource, "RESOURCE_NOT_FOUND");
        }
    }
    
    /**
     * Handle requests to function resources by name like /programs/current/functions/by-name/{name}/variables
     */
    private void handleFunctionResourceByNameRESTful(HttpExchange exchange, String functionName, String resource) throws IOException {
        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found with name: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }
        
        if (resource.equals("variables")) {
            handleFunctionVariables(exchange, function);
        } else if (resource.equals("decompile")) {
            handleDecompileFunction(exchange, function);
        } else if (resource.equals("disassembly")) {
            handleDisassembleFunction(exchange, function);
        } else {
            sendErrorResponse(exchange, 404, "Function resource not found: " + resource, "RESOURCE_NOT_FOUND");
        }
    }
    
    /**
     * Handle PATCH requests to update a function using the RESTful endpoint
     */
    private void handleUpdateFunctionRESTful(HttpExchange exchange, Function function) throws IOException {
        // Implementation similar to handleUpdateFunction but with RESTful response structure
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }
        
        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String newName = params.get("name");
        String signature = params.get("signature");
        String comment = params.get("comment");
        
        // Apply changes
        boolean changed = false;
        
        if (newName != null && !newName.isEmpty() && !newName.equals(function.getName())) {
            // Rename function
            try {
                TransactionHelper.executeInTransaction(program, "Rename function to " + newName, () -> {
                    function.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to rename function: " + e.getMessage(), "RENAME_FAILED");
                return;
            }
        }

        if (signature != null && !signature.isEmpty()) {
            try {
                boolean success = TransactionHelper.executeInTransaction(program, "Set function signature for " + function.getName(), () -> {
                    return GhidraUtil.setFunctionSignature(function, signature);
                });

                if (!success) {
                    sendErrorResponse(exchange, 400, "Failed to set function signature: invalid signature format", "SIGNATURE_FAILED");
                    return;
                }
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function signature: " + e.getMessage(), "SIGNATURE_FAILED");
                return;
            }
        }

        if (comment != null) {
            try {
                TransactionHelper.executeInTransaction(program, "Set comment on function " + function.getName(), () -> {
                    function.setComment(comment);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function comment: " + e.getMessage(), "COMMENT_FAILED");
                return;
            }
        }

        if (!changed) {
            sendErrorResponse(exchange, 400, "No changes specified", "NO_CHANGES");
            return;
        }

        // Return updated function with RESTful response structure
        FunctionInfo info = buildFunctionInfo(function);

        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(info);

        // Add HATEOAS links
        builder.addLink("self", "/programs/current/functions/" + function.getEntryPoint());
        builder.addLink("by_name", "/programs/current/functions/by-name/" + function.getName());
        builder.addLink("program", "/programs/current");

        sendJsonResponse(exchange, builder.build(), 200);
    }
    
    /**
     * Handle DELETE requests to delete a function using the RESTful endpoint
     */
    private void handleDeleteFunctionRESTful(HttpExchange exchange, Function function) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }

        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found", "FUNCTION_NOT_FOUND");
            return;
        }

        String functionName = function.getName();
        Address entryPoint = function.getEntryPoint();
        String entryPointStr = entryPoint.toString();

        try {
            Boolean deleted = TransactionHelper.executeInTransaction(program,
                "Delete function " + functionName + " at " + entryPointStr,
                () -> program.getFunctionManager().removeFunction(entryPoint));

            if (!Boolean.TRUE.equals(deleted)) {
                sendErrorResponse(exchange, 400,
                    "Failed to delete function at address: " + entryPointStr,
                    "DELETE_FAILED");
                return;
            }

            DecompilerCache cache = getDecompilerCache();
            if (cache != null) {
                cache.invalidate(entryPoint);
            }

            Map<String, Object> result = new HashMap<>();
            result.put("deleted", true);
            result.put("name", functionName);
            result.put("address", entryPointStr);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);

            builder.addLink("functions", "/functions");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400,
                "Failed to delete function: " + e.getMessage(),
                "DELETE_FAILED");
        }
    }
    
    /**
     * Handle POST requests to create a new function using the RESTful endpoint
     */
    private void handleCreateFunctionRESTful(HttpExchange exchange) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }
        
        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String addressStr = params.get("address");
        
        if (addressStr == null || addressStr.isEmpty()) {
            sendErrorResponse(exchange, 400, "Missing address parameter", "MISSING_PARAMETER");
            return;
        }
        
        // Get address
        AddressFactory addressFactory = program.getAddressFactory();
        Address address;
        
        try {
            address = addressFactory.getAddress(addressStr);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Invalid address format: " + addressStr, "INVALID_ADDRESS");
            return;
        }
        
        if (address == null) {
            sendErrorResponse(exchange, 400, "Invalid address: " + addressStr, "INVALID_ADDRESS");
            return;
        }
        
        // Check if address is in a valid memory block
        if (program.getMemory().getBlock(address) == null) {
             sendErrorResponse(exchange, 400, "Address is not in a defined memory block: " + addressStr, "INVALID_ADDRESS");
             return;
        }
        
        // Check if function already exists
        if (program.getFunctionManager().getFunctionAt(address) != null) {
            sendErrorResponse(exchange, 409, "Function already exists at address: " + addressStr, "FUNCTION_EXISTS");
            return;
        }
        
        // Use CreateFunctionCmd — same as pressing F in the UI
        try {
            Function function = TransactionHelper.executeInTransaction(program, "Create function at " + addressStr, () -> {
                ghidra.app.cmd.function.CreateFunctionCmd cmd =
                    new ghidra.app.cmd.function.CreateFunctionCmd(address);
                if (!cmd.applyTo(program)) {
                    throw new Exception(cmd.getStatusMsg());
                }
                return program.getFunctionManager().getFunctionAt(address);
            });

            if (function == null) {
                sendErrorResponse(exchange, 500, "Function created but not found at address", "CREATE_FAILED");
                return;
            }

            FunctionInfo info = buildFunctionInfo(function);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(info);

            builder.addLink("self", "/functions/" + function.getEntryPoint());
            builder.addLink("by_name", "/functions/by-name/" + function.getName());
            builder.addLink("program", "/program");
            builder.addLink("decompile", "/functions/" + function.getEntryPoint() + "/decompile");
            builder.addLink("disassembly", "/functions/" + function.getEntryPoint() + "/disassembly");

            sendJsonResponse(exchange, builder.build(), 201);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Failed to create function: " + e.getMessage(), "CREATE_FAILED");
        }
    }

    private Map<String, Object> buildFunctionListEntry(Function f) {
        Map<String, Object> func = new HashMap<>();
        func.put("name", f.getName());
        func.put("address", f.getEntryPoint().toString());

        Map<String, Object> links = new HashMap<>();
        Map<String, String> selfLink = new HashMap<>();
        selfLink.put("href", "/functions/" + f.getEntryPoint());
        links.put("self", selfLink);
        Map<String, String> programLink = new HashMap<>();
        programLink.put("href", "/program");
        links.put("program", programLink);
        func.put("_links", links);

        return func;
    }

    /**
     * Handle requests to the /functions endpoint
     */
    public void handleFunctions(HttpExchange exchange) throws IOException {
        try {
            // Always check for program availability first
            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
                return;
            }

            if ("GET".equals(exchange.getRequestMethod())) {
                Map<String, String> params = parseQueryParams(exchange);
                int offset = parseIntOrDefault(params.get("offset"), 0);
                int limit = parseIntOrDefault(params.get("limit"), 100);
                String nameFilter = params.get("name");
                String nameContainsFilter = params.get("name_contains");
                String nameRegexFilter = params.get("name_matches_regex");
                String addrFilter = params.get("addr");
                String containingAddrFilter = params.get("containing_addr");
                String afterAddrFilter = params.get("after");
                String beforeAddrFilter = params.get("before");
                String addrMinFilter = params.get("addr_min");
                String addrMaxFilter = params.get("addr_max");

                List<Map<String, Object>> functions = new ArrayList<>();

                if (afterAddrFilter != null && !afterAddrFilter.isEmpty()) {
                    try {
                        Address afterAddr = program.getAddressFactory().getAddress(afterAddrFilter);
                        GhidraSwing.runRead(() -> {
                            for (Function f : program.getFunctionManager().getFunctions(afterAddr, true)) {
                                if (f.getEntryPoint().compareTo(afterAddr) > 0) {
                                    functions.add(buildFunctionListEntry(f));
                                    break;
                                }
                            }
                        });
                    } catch (Exception e) {
                        sendErrorResponse(exchange, 400, "Invalid after format: " + afterAddrFilter, "INVALID_PARAMETER");
                        return;
                    }
                } else if (beforeAddrFilter != null && !beforeAddrFilter.isEmpty()) {
                    try {
                        Address beforeAddr = program.getAddressFactory().getAddress(beforeAddrFilter);
                        GhidraSwing.runRead(() -> {
                            for (Function f : program.getFunctionManager().getFunctions(beforeAddr, false)) {
                                if (f.getEntryPoint().compareTo(beforeAddr) < 0) {
                                    functions.add(buildFunctionListEntry(f));
                                    break;
                                }
                            }
                        });
                    } catch (Exception e) {
                        sendErrorResponse(exchange, 400, "Invalid before format: " + beforeAddrFilter, "INVALID_PARAMETER");
                        return;
                    }
                } else if (containingAddrFilter != null && !containingAddrFilter.isEmpty()) {
                    try {
                        Address containingAddr = program.getAddressFactory().getAddress(containingAddrFilter);
                        Function containingFunc = program.getFunctionManager().getFunctionContaining(containingAddr);

                        if (containingFunc != null) {
                            boolean matches = true;

                            if (nameFilter != null && !containingFunc.getName().equals(nameFilter)) {
                                matches = false;
                            }
                            if (nameContainsFilter != null && !containingFunc.getName().toLowerCase().contains(nameContainsFilter.toLowerCase())) {
                                matches = false;
                            }
                            if (nameRegexFilter != null && !java.util.regex.Pattern.compile(nameRegexFilter).matcher(containingFunc.getName()).find()) {
                                matches = false;
                            }
                            if (addrFilter != null && !containingFunc.getEntryPoint().toString().equals(addrFilter)) {
                                matches = false;
                            }

                            if (matches) {
                                functions.add(buildFunctionListEntry(containingFunc));
                            }
                        }
                    } catch (Exception e) {
                        sendErrorResponse(exchange, 400, "Invalid containing_addr format: " + containingAddrFilter, "INVALID_PARAMETER");
                        return;
                    }
                } else {
                    Address addrMin = null;
                    Address addrMax = null;
                    try {
                        if (addrMinFilter != null && !addrMinFilter.isEmpty()) {
                            addrMin = program.getAddressFactory().getAddress(addrMinFilter);
                        }
                        if (addrMaxFilter != null && !addrMaxFilter.isEmpty()) {
                            addrMax = program.getAddressFactory().getAddress(addrMaxFilter);
                        }
                    } catch (Exception e) {
                        sendErrorResponse(exchange, 400, "Invalid address range: " + e.getMessage(), "INVALID_PARAMETER");
                        return;
                    }

                    final Address fAddrMin = addrMin;
                    final Address fAddrMax = addrMax;
                    GhidraSwing.runRead(() -> {
                        for (Function f : program.getFunctionManager().getFunctions(true)) {
                            if (nameFilter != null && !f.getName().equals(nameFilter)) {
                                continue;
                            }
                            if (nameContainsFilter != null && !f.getName().toLowerCase().contains(nameContainsFilter.toLowerCase())) {
                                continue;
                            }
                            if (nameRegexFilter != null && !java.util.regex.Pattern.compile(nameRegexFilter).matcher(f.getName()).find()) {
                                continue;
                            }
                            if (addrFilter != null && !f.getEntryPoint().toString().equals(addrFilter)) {
                                continue;
                            }
                            if (fAddrMin != null && f.getEntryPoint().compareTo(fAddrMin) < 0) {
                                continue;
                            }
                            if (fAddrMax != null && f.getEntryPoint().compareTo(fAddrMax) > 0) {
                                continue;
                            }

                            functions.add(buildFunctionListEntry(f));
                        }
                    });
                }
                
                // Apply pagination
                int endIndex = Math.min(functions.size(), offset + limit);
                List<Map<String, Object>> paginatedFunctions = offset < functions.size() 
                    ? functions.subList(offset, endIndex) 
                    : new ArrayList<>();
                
                // Build response with pagination links
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(paginatedFunctions);
                
                // Add pagination metadata
                Map<String, Object> metadata = new HashMap<>();
                metadata.put("size", functions.size());
                metadata.put("offset", offset);
                metadata.put("limit", limit);
                builder.metadata(metadata);
                
                // Add HATEOAS links
                builder.addLink("self", "/functions?offset=" + offset + "&limit=" + limit);
                
                // Add next/prev links if applicable
                if (endIndex < functions.size()) {
                    builder.addLink("next", "/functions?offset=" + endIndex + "&limit=" + limit);
                }
                
                if (offset > 0) {
                    int prevOffset = Math.max(0, offset - limit);
                    builder.addLink("prev", "/functions?offset=" + prevOffset + "&limit=" + limit);
                }
                
                // Add link to create a new function
                builder.addLink("create", "/functions", "POST");
                
                sendJsonResponse(exchange, builder.build(), 200);
            } else if ("POST".equals(exchange.getRequestMethod())) {
                // Create a new function
                handleCreateFunction(exchange);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to the /functions/{name} endpoint
     */
    private void handleFunction(HttpExchange exchange, String path) throws IOException {
        try {
            String functionName;
            
            // If path is provided, use it; otherwise extract from the request URI
            if (path != null && path.startsWith("/functions/")) {
                functionName = path.substring("/functions/".length());
            } else {
                String requestPath = exchange.getRequestURI().getPath();
                functionName = requestPath.substring("/functions/".length());
            }
            
            // Check for nested resources
            if (functionName.contains("/")) {
                handleFunctionResource(exchange, functionName);
                return;
            }
            
            String method = exchange.getRequestMethod();
            
            if ("GET".equals(method)) {
                // Get function details
                handleGetFunction(exchange, functionName);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunction(exchange, functionName);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunction(exchange, functionName);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions/{name} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }
    
    /**
     * Handle requests to the /functions/{name} endpoint derived from the path
     */
    private void handleFunctionByPath(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            String functionName = path.substring("/functions/".length());
            
            // Check for nested resources
            if (functionName.contains("/")) {
                handleFunctionResource(exchange, functionName);
                return;
            }
            
            String method = exchange.getRequestMethod();
            
            if ("GET".equals(method)) {
                // Get function details
                handleGetFunction(exchange, functionName);
            } else if ("PATCH".equals(method)) {
                // Update function
                handleUpdateFunction(exchange, functionName);
            } else if ("DELETE".equals(method)) {
                // Delete function
                handleDeleteFunction(exchange, functionName);
            } else {
                sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
            }
        } catch (Exception e) {
            Msg.error(this, "Error handling /functions/{name} endpoint", e);
            sendErrorResponse(exchange, 500, "Internal Server Error: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to function resources like /functions/{name}/decompile
     */
    private void handleFunctionResource(HttpExchange exchange, String functionIdent, String resource) throws IOException {
        Function function = null;
        
        // Try to find function by address first
        function = findFunctionByAddress(functionIdent);
        
        // If not found by address, try by name
        if (function == null) {
            function = findFunctionByName(functionIdent);
        }
        
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionIdent, "FUNCTION_NOT_FOUND");
            return;
        }
        
        if (resource.equals("decompile")) {
            handleDecompileFunction(exchange, function);
        } else if (resource.equals("disassembly")) {
            handleDisassembleFunction(exchange, function);
        } else if (resource.equals("variables")) {
            handleFunctionVariables(exchange, function);
        } else if (resource.startsWith("variables/")) {
            // Handle variable operations
            String variableName = resource.substring("variables/".length());
            if ("PATCH".equals(exchange.getRequestMethod())) {
                handleUpdateVariable(exchange, function, variableName);
            } else if ("DELETE".equals(exchange.getRequestMethod())) {
                handleDeleteVariable(exchange, function, variableName);
            } else {
                sendErrorResponse(exchange, 405, "Method not allowed for variable operations", "METHOD_NOT_ALLOWED");
            }
        } else {
            sendErrorResponse(exchange, 404, "Function resource not found: " + resource, "RESOURCE_NOT_FOUND");
        }
    }
    
    private void handleFunctionResource(HttpExchange exchange, String functionPath) throws IOException {
        int slashIndex = functionPath.indexOf('/');
        if (slashIndex == -1) {
            sendErrorResponse(exchange, 404, "Invalid function resource path: " + functionPath, "RESOURCE_NOT_FOUND");
            return;
        }
        String functionIdent = functionPath.substring(0, slashIndex);
        String resource = functionPath.substring(slashIndex + 1);
        
        handleFunctionResource(exchange, functionIdent, resource);
    }

    /**
     * Handle GET requests to get function details
     */
    public void handleGetFunction(HttpExchange exchange, String functionName) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }
        
        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }
        
        // Build function info
        FunctionInfo info = buildFunctionInfo(function);
        
        // Build response with HATEOAS links
        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(info);
        
        // Add HATEOAS links
        builder.addLink("self", "/functions/" + functionName);
        builder.addLink("program", "/programs/current");
        builder.addLink("decompile", "/functions/" + functionName + "/decompile");
        builder.addLink("disassembly", "/functions/" + functionName + "/disassembly");
        builder.addLink("variables", "/functions/" + functionName + "/variables");
        
        // Add xrefs links
        builder.addLink("xrefs_to", "/programs/current/xrefs?to_addr=" + function.getEntryPoint().toString());
        builder.addLink("xrefs_from", "/programs/current/xrefs?from_addr=" + function.getEntryPoint().toString());
        
        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle PATCH requests to update a function
     */
    private void handleUpdateFunction(HttpExchange exchange, String functionName) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }
        
        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }
        
        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String newName = params.get("name");
        String signature = params.get("signature");
        String comment = params.get("comment");
        
        // Apply changes
        boolean changed = false;
        
        if (newName != null && !newName.isEmpty() && !newName.equals(function.getName())) {
            // Rename function
            try {
                TransactionHelper.executeInTransaction(program, "Rename function to " + newName, () -> {
                    function.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to rename function: " + e.getMessage(), "RENAME_FAILED");
                return;
            }
        }

        if (signature != null && !signature.isEmpty()) {
            try {
                boolean success = TransactionHelper.executeInTransaction(program, "Set function signature for " + function.getName(), () -> {
                    return GhidraUtil.setFunctionSignature(function, signature);
                });

                if (!success) {
                    sendErrorResponse(exchange, 400, "Failed to set function signature: invalid signature format", "SIGNATURE_FAILED");
                    return;
                }
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function signature: " + e.getMessage(), "SIGNATURE_FAILED");
                return;
            }
        }

        if (comment != null) {
            try {
                TransactionHelper.executeInTransaction(program, "Set comment on function " + function.getName(), () -> {
                    function.setComment(comment);
                    return null;
                });
                changed = true;
            } catch (Exception e) {
                sendErrorResponse(exchange, 400, "Failed to set function comment: " + e.getMessage(), "COMMENT_FAILED");
                return;
            }
        }

        if (!changed) {
            sendErrorResponse(exchange, 400, "No changes specified", "NO_CHANGES");
            return;
        }

        // Return updated function
        FunctionInfo info = buildFunctionInfo(function);
        
        ResponseBuilder builder = new ResponseBuilder(exchange, port)
            .success(true)
            .result(info);
        
        // Add HATEOAS links
        builder.addLink("self", "/functions/" + function.getName());
        
        sendJsonResponse(exchange, builder.build(), 200);
    }

    /**
     * Handle DELETE requests to delete a function
     */
    private void handleDeleteFunction(HttpExchange exchange, String functionName) throws IOException {
        Function function = findFunctionByName(functionName);
        if (function == null) {
            sendErrorResponse(exchange, 404, "Function not found: " + functionName, "FUNCTION_NOT_FOUND");
            return;
        }

        handleDeleteFunctionRESTful(exchange, function);
    }

    /**
     * Handle POST requests to create a new function
     */
    private void handleCreateFunction(HttpExchange exchange) throws IOException {
        Program program = getCurrentProgram();
        if (program == null) {
            sendErrorResponse(exchange, 400, "No program is currently loaded", "NO_PROGRAM_LOADED");
            return;
        }
        
        // Parse request body
        Map<String, String> params = parseJsonPostParams(exchange);
        String addressStr = params.get("address");
        
        if (addressStr == null || addressStr.isEmpty()) {
            sendErrorResponse(exchange, 400, "Missing address parameter", "MISSING_PARAMETER");
            return;
        }
        
        // Get address
        AddressFactory addressFactory = program.getAddressFactory();
        Address address;
        
        try {
            address = addressFactory.getAddress(addressStr);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Invalid address format: " + addressStr, "INVALID_ADDRESS");
            return;
        }
        
        if (address == null) {
            sendErrorResponse(exchange, 400, "Invalid address: " + addressStr, "INVALID_ADDRESS");
            return;
        }
        
        // Check if function already exists
        if (program.getFunctionManager().getFunctionAt(address) != null) {
            sendErrorResponse(exchange, 409, "Function already exists at address: " + addressStr, "FUNCTION_EXISTS");
            return;
        }

        // Use CreateFunctionCmd — same as pressing F in the UI
        try {
            Function function = TransactionHelper.executeInTransaction(program, "Create function at " + addressStr, () -> {
                ghidra.app.cmd.function.CreateFunctionCmd cmd =
                    new ghidra.app.cmd.function.CreateFunctionCmd(address);
                if (!cmd.applyTo(program)) {
                    throw new Exception(cmd.getStatusMsg());
                }
                return program.getFunctionManager().getFunctionAt(address);
            });

            if (function == null) {
                sendErrorResponse(exchange, 500, "Function created but not found at address", "CREATE_FAILED");
                return;
            }

            FunctionInfo info = buildFunctionInfo(function);

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(info);

            builder.addLink("self", "/functions/" + function.getEntryPoint());
            builder.addLink("by_name", "/functions/by-name/" + function.getName());
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 201);
        } catch (Exception e) {
            sendErrorResponse(exchange, 400, "Failed to create function: " + e.getMessage(), "CREATE_FAILED");
        }
    }

    /**
     * Handle requests to decompile a function
     */
    public void handleDecompileFunction(HttpExchange exchange, Function function) throws IOException {
        if ("GET".equals(exchange.getRequestMethod())) {
            Map<String, String> params = parseQueryParams(exchange);
            boolean syntaxTree = Boolean.parseBoolean(params.getOrDefault("syntax_tree", "false"));
            String style = params.getOrDefault("style", "normalize");
            String format = params.getOrDefault("format", "structured");
            boolean showConstants = Boolean.parseBoolean(params.getOrDefault("show_constants", "true"));
            int timeout = Math.max(1, parseIntOrDefault(params.get("timeout"), DEFAULT_DECOMPILATION_TIMEOUT_SECONDS));

            // Line filtering parameters for context management
            int startLine = parseIntOrDefault(params.get("start_line"), -1);
            int endLine = parseIntOrDefault(params.get("end_line"), -1);
            int maxLines = parseIntOrDefault(params.get("max_lines"), -1);

            DecompileResults decompResults = decompileWithStatus(function, timeout, showConstants);
            boolean decompileCompleted = decompResults != null &&
                                        decompResults.decompileCompleted() &&
                                        decompResults.getDecompiledFunction() != null;
            boolean timedOut = decompResults != null && decompResults.isTimedOut();
            String decompileError = decompResults != null ? decompResults.getErrorMessage() : null;
            int suggestedTimeout = Math.max(timeout * 2, DEFAULT_DECOMPILATION_TIMEOUT_SECONDS);

            String decompilation = null;
            if (decompileCompleted) {
                decompilation = decompResults.getDecompiledFunction().getC();
            } else if (timedOut) {
                decompilation = "// Decompilation timed out after " + timeout + " seconds.\n" +
                               "// This function likely needs more time.\n" +
                               "// Retry with a higher timeout (for example timeout=" + suggestedTimeout + ").";
            } else if (decompileError != null && !decompileError.isEmpty()) {
                decompilation = "// Decompilation did not complete.\n// " + decompileError;
            } else {
                decompilation = "// Decompilation did not complete.\n" +
                               "// Retry with a higher timeout (for example timeout=" + suggestedTimeout + ").";
            }

            // Apply line filtering if requested
            String filteredDecompilation = decompilation;
            int totalLines = 0;
            if (decompilation != null) {
                String[] lines = decompilation.split("\n");
                totalLines = lines.length;

                // Apply line range filtering
                if (startLine > 0 || endLine > 0 || maxLines > 0) {
                    int start = startLine > 0 ? Math.max(0, startLine - 1) : 0;
                    int end = endLine > 0 ? Math.min(lines.length, endLine) : lines.length;

                    // If maxLines is specified, limit the range
                    if (maxLines > 0) {
                        end = Math.min(end, start + maxLines);
                    }

                    if (start < lines.length) {
                        StringBuilder filtered = new StringBuilder();
                        for (int i = start; i < end && i < lines.length; i++) {
                            if (i > start) {
                                filtered.append("\n");
                            }
                            filtered.append(lines[i]);
                        }
                        filteredDecompilation = filtered.toString();
                    } else {
                        filteredDecompilation = "// No lines in specified range";
                    }
                }
            }

            // Create function info
            Map<String, Object> functionInfo = new HashMap<>();
            functionInfo.put("address", function.getEntryPoint().toString());
            functionInfo.put("name", function.getName());

            // Create the result structure according to GHIDRA_HTTP_API.md
            Map<String, Object> result = new HashMap<>();
            result.put("function", functionInfo);
            result.put("decompiled", filteredDecompilation != null ? filteredDecompilation : "// Decompilation failed");
            result.put("timeout_seconds", timeout);
            result.put("decompile_completed", decompileCompleted);
            result.put("timed_out", timedOut);

            if (!decompileCompleted) {
                result.put("retry_recommended", true);
                result.put("suggested_timeout_seconds", suggestedTimeout);
                result.put("message", timedOut
                    ? "Decompilation timed out; retry with a higher timeout."
                    : "Decompilation did not complete; retry with a higher timeout.");
                if (decompileError != null && !decompileError.isEmpty()) {
                    result.put("decompile_error", decompileError);
                }
            }

            // Add metadata about line filtering if applied
            if (startLine > 0 || endLine > 0 || maxLines > 0) {
                Map<String, Object> filterInfo = new HashMap<>();
                filterInfo.put("total_lines", totalLines);
                if (startLine > 0) filterInfo.put("start_line", startLine);
                if (endLine > 0) filterInfo.put("end_line", endLine);
                if (maxLines > 0) filterInfo.put("max_lines", maxLines);
                result.put("filter", filterInfo);
            }

            // Add syntax tree if requested
            if (syntaxTree) {
                result.put("syntax_tree", "Syntax tree not implemented");
            }
            
            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);
            
            // Path for links (updated to use the correct paths)
            String functionPath = "/functions/" + function.getEntryPoint().toString();
            
            // Add HATEOAS links
            builder.addLink("self", functionPath + "/decompile");
            builder.addLink("function", functionPath);
            builder.addLink("disassembly", functionPath + "/disassembly");
            builder.addLink("variables", functionPath + "/variables");
            builder.addLink("program", "/program");
            
            sendJsonResponse(exchange, builder.build(), 200);
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
        }
    }

    private DecompileResults decompileWithStatus(Function function, int timeout, boolean showConstants) {
        DecompilerCache cache = getDecompilerCache();
        if (cache != null) {
            return cache.getDecompileResults(function, timeout);
        }

        Program program = function.getProgram();
        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();

        if (showConstants) {
            options.setEliminateUnreachable(true);
            options.grabFromProgram(program);
        }

        decompiler.setOptions(options);
        decompiler.openProgram(program);

        try {
            return decompiler.decompileFunction(function, timeout, TaskMonitor.DUMMY);
        } catch (Exception e) {
            Msg.error(this, "Error during decompilation of function: " + function.getName(), e);
            return null;
        } finally {
            decompiler.dispose();
        }
    }

    /**
     * Handle requests to disassemble a function
     */
    public void handleDisassembleFunction(HttpExchange exchange, Function function) throws IOException {
        if ("GET".equals(exchange.getRequestMethod())) {
            Map<String, String> params = parseQueryParams(exchange);
            int offset = parseIntOrDefault(params.get("offset"), 0);
            int limit = parseIntOrDefault(params.get("limit"), 0);

            List<Map<String, Object>> allInstructions = new ArrayList<>();

            Program program = function.getProgram();
            if (program != null) {
                final Program prog = program;
                try {
                    GhidraSwing.runRead(() -> {
                        Address startAddr = function.getEntryPoint();
                        Address endAddr = function.getBody().getMaxAddress();

                        ghidra.program.model.listing.Listing listing = prog.getListing();
                        ghidra.program.model.listing.InstructionIterator instrIter =
                            listing.getInstructions(startAddr, true);

                        while (instrIter.hasNext()) {
                            ghidra.program.model.listing.Instruction instr = instrIter.next();

                            if (instr.getAddress().compareTo(endAddr) > 0) {
                                break;
                            }

                            Map<String, Object> instrMap = new HashMap<>();
                            instrMap.put("address", instr.getAddress().toString());

                            byte[] bytes = new byte[instr.getLength()];
                            prog.getMemory().getBytes(instr.getAddress(), bytes);
                            StringBuilder hexBytes = new StringBuilder();
                            for (byte b : bytes) {
                                hexBytes.append(String.format("%02X", b & 0xFF));
                            }
                            instrMap.put("bytes", hexBytes.toString());

                            instrMap.put("mnemonic", instr.getMnemonicString());
                            instrMap.put("operands", instr.toString().substring(instr.getMnemonicString().length()).trim());

                            allInstructions.add(instrMap);
                        }
                        return null;
                    });
                } catch (Exception e) {
                    Msg.error(this, "Error getting disassembly for function: " + function.getName(), e);
                }

                if (allInstructions.isEmpty()) {
                    Address addr = function.getEntryPoint();
                    for (int i = 0; i < 5; i++) {
                        Map<String, Object> instruction = new HashMap<>();
                        instruction.put("address", addr.toString());
                        instruction.put("mnemonic", "???");
                        instruction.put("operands", "???");
                        instruction.put("bytes", "????");
                        allInstructions.add(instruction);
                        addr = addr.add(2);
                    }
                }
            }

            int totalCount = allInstructions.size();

            // Apply pagination: offset/limit. limit=0 means return all.
            int startIndex = Math.min(offset, totalCount);
            int endIndex = (limit > 0) ? Math.min(startIndex + limit, totalCount) : totalCount;
            List<Map<String, Object>> page = allInstructions.subList(startIndex, endIndex);

            Map<String, Object> functionInfo = new HashMap<>();
            functionInfo.put("address", function.getEntryPoint().toString());
            functionInfo.put("name", function.getName());
            functionInfo.put("signature", function.getSignature().toString());

            Map<String, Object> result = new HashMap<>();
            result.put("function", functionInfo);
            result.put("instructions", page);
            result.put("totalInstructions", totalCount);
            result.put("offset", startIndex);
            result.put("limit", limit);
            result.put("returned", page.size());

            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);

            String functionPath = "/functions/" + function.getEntryPoint().toString();
            String basePath = functionPath + "/disassembly";

            if (limit > 0) {
                builder.addLink("self", basePath + "?offset=" + startIndex + "&limit=" + limit);
                if (endIndex < totalCount) {
                    builder.addLink("next", basePath + "?offset=" + endIndex + "&limit=" + limit);
                }
                if (startIndex > 0) {
                    int prevOffset = Math.max(0, startIndex - limit);
                    builder.addLink("prev", basePath + "?offset=" + prevOffset + "&limit=" + limit);
                }
            } else {
                builder.addLink("self", basePath);
            }
            builder.addLink("function", functionPath);
            builder.addLink("decompile", functionPath + "/decompile");
            builder.addLink("variables", functionPath + "/variables");
            builder.addLink("program", "/program");

            sendJsonResponse(exchange, builder.build(), 200);
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
        }
    }

    /**
     * Handle requests to get function variables
     */
    public void handleFunctionVariables(HttpExchange exchange, Function function) throws IOException {
        if ("GET".equals(exchange.getRequestMethod())) {
            List<Map<String, Object>> variables;
            DecompilerCache cache = getDecompilerCache();
            if (cache != null) {
                // Decompilation manages its own threading - keep it off the EDT.
                DecompileResults results = cache.getDecompileResults(function, DEFAULT_DECOMPILATION_TIMEOUT_SECONDS);
                HighFunction hf = (results != null && results.decompileCompleted()) ? results.getHighFunction() : null;
                variables = GhidraSwing.runRead(() -> { return GhidraUtil.getFunctionVariables(function, hf); });
            } else {
                // The no-arg overload decompiles internally; the decompiler manages its own
                // threading and must NOT run on the EDT, so this stays off the Swing thread.
                variables = GhidraUtil.getFunctionVariables(function);
            }
            
            List<Map<String, Object>> parameters = new ArrayList<>();
            List<Map<String, Object>> localVariables = new ArrayList<>();
            for (Map<String, Object> variable : variables) {
                if (!variable.containsKey("dataType") && variable.containsKey("type")) {
                    variable.put("dataType", variable.get("type"));
                }

                Object isParameter = variable.get("isParameter");
                if (Boolean.TRUE.equals(isParameter)) {
                    parameters.add(variable);
                } else {
                    localVariables.add(variable);
                }
            }

            Map<String, Object> functionInfo = new HashMap<>();
            functionInfo.put("address", function.getEntryPoint().toString());
            functionInfo.put("name", function.getName());
            if (function.getReturnType() != null) {
                functionInfo.put("returnType", function.getReturnType().getName());
            }
            if (function.getCallingConventionName() != null) {
                functionInfo.put("callingConvention", function.getCallingConventionName());
            }
            
            Map<String, Object> result = new HashMap<>();
            result.put("function", functionInfo);
            result.put("functionName", function.getName());
            result.put("variables", variables);
            result.put("parameters", parameters);
            result.put("localVariables", localVariables);
            
            // Update to use the correct paths
            String functionPath = "/functions/" + function.getEntryPoint().toString();
            String functionByNamePath = "/functions/by-name/" + function.getName();
            
            ResponseBuilder builder = new ResponseBuilder(exchange, port)
                .success(true)
                .result(result);
            
            builder.addLink("self", functionPath + "/variables");
            builder.addLink("function", functionPath);
            builder.addLink("by_name", functionByNamePath);
            builder.addLink("decompile", functionPath + "/decompile");
            builder.addLink("disassembly", functionPath + "/disassembly");
            builder.addLink("program", "/program");
            
            sendJsonResponse(exchange, builder.build(), 200);
        } else if ("PATCH".equals(exchange.getRequestMethod())) {
            String path = exchange.getRequestURI().getPath();
            if (path.contains("/variables/")) {
                String variableName = path.substring(path.lastIndexOf('/') + 1);
                variableName = URLDecoder.decode(variableName, StandardCharsets.UTF_8);
                handleUpdateVariable(exchange, function, variableName);
            } else {
                sendErrorResponse(exchange, 400, "Missing variable name", "MISSING_PARAMETER");
            }
        } else if ("DELETE".equals(exchange.getRequestMethod())) {
            String path = exchange.getRequestURI().getPath();
            if (path.contains("/variables/")) {
                String variableName = path.substring(path.lastIndexOf('/') + 1);
                variableName = URLDecoder.decode(variableName, StandardCharsets.UTF_8);
                handleDeleteVariable(exchange, function, variableName);
            } else {
                sendErrorResponse(exchange, 400, "Missing variable name", "MISSING_PARAMETER");
            }
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED");
        }
    }

    /**
     * Handle requests to update a function variable
     */
    private void handleUpdateVariable(HttpExchange exchange, Function function, String variableName) throws IOException {
        try {
            // Parse the request body to get the update parameters
            Map<String, String> params = parseJsonPostParams(exchange);
            String newName = params.get("name");
            String newDataType = params.get("data_type");
            if (newDataType == null) {
                newDataType = params.get("type");
            }
            boolean hasNewName = newName != null && !newName.trim().isEmpty();
            boolean hasNewDataType = newDataType != null && !newDataType.trim().isEmpty();
            
            if (!hasNewName && !hasNewDataType) {
                sendErrorResponse(exchange, 400, "Missing update parameters - name or data_type required", "MISSING_PARAMETER");
                return;
            }
            
            // Use transaction to update variable
            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            DataType resolvedDataType = null;
            if (hasNewDataType) {
                resolvedDataType = GhidraUtil.resolveDataType(program, newDataType);
                if (resolvedDataType == null) {
                    sendErrorResponse(exchange, 400, "Unable to resolve data type: " + newDataType, "INVALID_DATA_TYPE");
                    return;
                }
            }
            final DataType variableDataType = resolvedDataType;
            final String requestedName = hasNewName ? newName.trim() : null;
            
            // Get DecompileResults — prefer cache
            DecompilerCache cache = getDecompilerCache();
            DecompileResults decompResults;
            if (cache != null) {
                decompResults = cache.getDecompileResults(function, DEFAULT_DECOMPILATION_TIMEOUT_SECONDS);
            } else {
                DecompInterface decomp = new DecompInterface();
                try {
                    decomp.openProgram(program);
                    decompResults = decomp.decompileFunction(function, DEFAULT_DECOMPILATION_TIMEOUT_SECONDS, new ConsoleTaskMonitor());
                } finally {
                    decomp.dispose();
                }
            }

            HighFunction highFunc =
                (decompResults != null && decompResults.decompileCompleted()) ? decompResults.getHighFunction() : null;
            final HighFunction variableHighFunc = highFunc;

            String updateSource = TransactionHelper.executeInTransaction(program, "Update variable " + variableName + " in " + function.getName(), () -> {
                try {
                    if (variableHighFunc != null) {
                        for (Iterator<HighSymbol> symbolIter = variableHighFunc.getLocalSymbolMap().getSymbols(); symbolIter.hasNext();) {
                            HighSymbol symbol = symbolIter.next();
                            if (symbol.getName().equals(variableName)) {
                                try {
                                    String updatedName = requestedName != null ? requestedName : symbol.getName();
                                    HighFunctionDBUtil.updateDBVariable(symbol, updatedName, variableDataType, SourceType.USER_DEFINED);
                                    return "decompiler";
                                } catch (Exception e) {
                                    Msg.warn(this, "Decompiler variable update failed for " + variableName +
                                        "; trying database variable fallback", e);
                                    break;
                                }
                            }
                        }
                    }

                    return updateDatabaseVariable(function, variableName, requestedName, variableDataType);
                } catch (Exception e) {
                    Msg.error(this, "Error updating variable: " + e.getMessage(), e);
                    return null;
                }
            });

            // Invalidate cache entry after write
            if (cache != null) {
                cache.invalidate(function.getEntryPoint());
            }
            
            if (updateSource != null) {
                // Create a successful response
                Map<String, Object> result = new HashMap<>();
                result.put("name", requestedName != null ? requestedName : variableName);
                if (variableDataType != null) {
                    result.put("data_type", variableDataType.getDisplayName());
                }
                result.put("function", function.getName());
                result.put("address", function.getEntryPoint().toString());
                result.put("source", updateSource);
                result.put("message", "Variable updated successfully");
                
                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(result);
                
                sendJsonResponse(exchange, builder.build(), 200);
            } else {
                sendErrorResponse(exchange, 404, "Function resource not found: variables/" + variableName, "RESOURCE_NOT_FOUND");
            }
        } catch (Exception e) {
            sendErrorResponse(exchange, 500, "Error processing variable update request: " + e.getMessage(), "INTERNAL_ERROR");
        }
    }

    /**
     * Handle requests to delete a database-backed function variable.
     */
    private void handleDeleteVariable(HttpExchange exchange, Function function, String variableName) throws IOException {
        try {
            Program program = getCurrentProgram();
            if (program == null) {
                sendErrorResponse(exchange, 400, "No program loaded", "NO_PROGRAM_LOADED");
                return;
            }

            Map<String, String> params = parseQueryParams(exchange);
            String kind = params.getOrDefault("kind", "local").trim().toLowerCase();
            String storage = params.get("storage");
            if (!kind.equals("local") && !kind.equals("parameter") && !kind.equals("any")) {
                sendErrorResponse(exchange, 400, "Invalid variable kind: " + kind, "INVALID_PARAMETER");
                return;
            }

            final String requestedKind = kind;
            final String requestedStorage = storage == null || storage.trim().isEmpty() ? null : storage.trim();

            String deleteSource = TransactionHelper.executeInTransaction(program,
                "Delete variable " + variableName + " in " + function.getName(), () -> {
                    try {
                        return deleteDatabaseVariable(function, variableName, requestedKind, requestedStorage);
                    } catch (Exception e) {
                        Msg.error(this, "Error deleting variable: " + e.getMessage(), e);
                        return null;
                    }
                });

            DecompilerCache cache = getDecompilerCache();
            if (cache != null) {
                cache.invalidate(function.getEntryPoint());
            }

            if (deleteSource != null) {
                Map<String, Object> result = new HashMap<>();
                result.put("name", variableName);
                result.put("function", function.getName());
                result.put("address", function.getEntryPoint().toString());
                result.put("kind", requestedKind);
                if (requestedStorage != null) {
                    result.put("storage", requestedStorage);
                }
                result.put("source", deleteSource);
                result.put("message", "Variable deleted successfully");

                ResponseBuilder builder = new ResponseBuilder(exchange, port)
                    .success(true)
                    .result(result);

                sendJsonResponse(exchange, builder.build(), 200);
            } else {
                sendErrorResponse(exchange, 404,
                    "Database-backed variable not found: variables/" + variableName,
                    "RESOURCE_NOT_FOUND");
            }
        } catch (Exception e) {
            sendErrorResponse(exchange, 500,
                "Error processing variable delete request: " + e.getMessage(),
                "INTERNAL_ERROR");
        }
    }

    private String deleteDatabaseVariable(Function function, String variableName, String kind, String storage)
            throws Exception {

        if (kind.equals("parameter") || kind.equals("any")) {
            for (int i = 0; i < function.getParameterCount(); i++) {
                Parameter parameter = function.getParameter(i);
                if (matchesVariable(parameter, variableName, storage)) {
                    function.removeParameter(i);
                    return "database-parameter";
                }
            }
        }

        if (kind.equals("local") || kind.equals("any")) {
            for (Variable variable : function.getAllVariables()) {
                if (variable instanceof Parameter) {
                    continue;
                }
                if (matchesVariable(variable, variableName, storage)) {
                    function.removeVariable(variable);
                    return "database-local";
                }
            }
        }

        return null;
    }

    private boolean matchesVariable(Variable variable, String variableName, String storage) {
        if (!variable.getName().equals(variableName)) {
            return false;
        }
        return storage == null || variable.getVariableStorage().toString().equals(storage);
    }

    private String updateDatabaseVariable(Function function, String variableName, String requestedName,
            DataType variableDataType) throws Exception {

        for (Parameter parameter : function.getParameters()) {
            if (parameter.getName().equals(variableName)) {
                try {
                    updateListingVariable(parameter, requestedName, variableDataType);
                } catch (Exception e) {
                    Msg.warn(this, "Direct parameter update failed for " + variableName +
                        "; rebuilding function parameters", e);
                    updateFunctionParameter(function, variableName, requestedName, variableDataType);
                }
                return "database-parameter";
            }
        }

        for (Variable variable : function.getAllVariables()) {
            if (variable instanceof Parameter) {
                continue;
            }
            if (variable.getName().equals(variableName)) {
                updateListingVariable(variable, requestedName, variableDataType);
                return "database-local";
            }
        }

        return null;
    }

    private void updateListingVariable(Variable variable, String requestedName, DataType variableDataType)
            throws Exception {
        if (variableDataType != null) {
            variable.setDataType(variableDataType, SourceType.USER_DEFINED);
        }
        if (requestedName != null && !requestedName.equals(variable.getName())) {
            variable.setName(requestedName, SourceType.USER_DEFINED);
        }
    }

    private void updateFunctionParameter(Function function, String variableName, String requestedName,
            DataType variableDataType) throws Exception {

        List<Parameter> updatedParameters = new ArrayList<>();
        Program program = function.getProgram();

        for (int i = 0; i < function.getParameterCount(); i++) {
            Parameter parameter = function.getParameter(i);
            String parameterName = parameter.getName().equals(variableName) && requestedName != null ?
                requestedName : parameter.getName();
            DataType parameterType = parameter.getName().equals(variableName) && variableDataType != null ?
                variableDataType : parameter.getDataType();

            try {
                updatedParameters.add(new ParameterImpl(
                    parameterName, parameterType, parameter.getVariableStorage(), program, SourceType.USER_DEFINED));
            } catch (Exception e) {
                Msg.warn(this, "Could not preserve storage for parameter " + parameter.getName() +
                    "; using dynamic storage", e);
                updatedParameters.add(new ParameterImpl(parameterName, parameterType, program, SourceType.USER_DEFINED));
            }
        }

        function.updateFunction(
            function.getCallingConventionName(),
            function.getReturn(),
            updatedParameters,
            Function.FunctionUpdateType.CUSTOM_STORAGE,
            true,
            SourceType.USER_DEFINED);
    }

    /**
     * Helper method to find a function by name
     */
    private Function findFunctionByName(String name) {
        Program program = getCurrentProgram();
        if (program == null) {
            return null;
        }
        
        return GhidraSwing.runRead(() -> {
            for (Function f : program.getFunctionManager().getFunctions(true)) {
                if (f.getName().equals(name)) {
                    return f;
                }
            }
            return null;
        });
    }
    
    private Function findFunctionByAddress(String addressString) {
        Program program = getCurrentProgram();
        if (program == null) {
            return null;
        }

        try {
            ghidra.program.model.address.Address address = program.getAddressFactory().getAddress(addressString);
            Function func = program.getFunctionManager().getFunctionAt(address);
            if (func == null) {
                func = program.getFunctionManager().getFunctionContaining(address);
            }
            return func;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Helper method to build a FunctionInfo object from a Function
     */
    private FunctionInfo buildFunctionInfo(Function function) {
        FunctionInfo.Builder builder = FunctionInfo.builder()
            .name(function.getName())
            .address(function.getEntryPoint().toString())
            .signature(function.getSignature().getPrototypeString());
        
        // Add return type
        if (function.getReturnType() != null) {
            builder.returnType(function.getReturnType().getName());
        }
        
        // Add calling convention
        if (function.getCallingConventionName() != null) {
            builder.callingConvention(function.getCallingConventionName());
        }
        
        // Add namespace
        if (function.getParentNamespace() != null) {
            builder.namespace(function.getParentNamespace().getName());
        }
        
        // Add external flag
        builder.isExternal(function.isExternal());
        
        // Add parameters
        for (int i = 0; i < function.getParameterCount(); i++) {
            ghidra.program.model.listing.Parameter param = function.getParameter(i);
            FunctionInfo.ParameterInfo paramInfo = FunctionInfo.ParameterInfo.builder()
                .name(param.getName())
                .dataType(param.getDataType().getName())
                .ordinal(i)
                .storage(param.getRegister() != null ? param.getRegister().getName() : "stack")
                .build();
            
            builder.addParameter(paramInfo);
        }
        
        return builder.build();
    }
}
