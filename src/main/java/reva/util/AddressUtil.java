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

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.LabelHistory;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import java.util.List;

/**
 * Utility functions for working with Ghidra addresses.
 * Provides consistent address formatting across all ReVa tools.
 */
public class AddressUtil {

    /**
     * Format an address for JSON output with consistent "0x" prefix.
     * This is the standard format used across all ReVa tool providers.
     *
     * @param address The Ghidra address to format
     * @return A hex string representation with "0x" prefix
     */
    public static String formatAddress(Address address) {
        if (address == null) {
            return null;
        }
        // Format the address with a consistent "0x" prefix
        // address with a 0x prefix.
        return address.toString("0x");
    }

    /**
     * Parse an address string that may or may not have a "0x" prefix.
     * This handles user input that might come in either format.
     *
     * @param program The Ghidra program to get the address space from
     * @param addressString The address string to parse (with or without "0x")
     * @return The parsed Address object, or null if parsing fails
     * @throws IllegalArgumentException when the string is digits alone with no
     *         leading zero, which could be hex or decimal; the message gives both readings
     */
    public static Address parseAddress(Program program, String addressString) {
        if (addressString == null || addressString.trim().isEmpty()) {
            return null;
        }

        // Remove "0x" prefix if present
        String cleanAddress = addressString.trim();
        if (cleanAddress.toLowerCase().startsWith("0x")) {
            cleanAddress = cleanAddress.substring(2);
        }

        // Digits alone, as a decimal number is written, could be either base, and
        // the two readings are different addresses. Refuse instead of guessing:
        // a wrong guess reads the wrong memory without any sign of it. Digits with
        // a leading zero are how listings print hex addresses ("00409700").
        if (cleanAddress.length() == addressString.trim().length() &&
                cleanAddress.matches("[1-9][0-9]+")) {
            String asDecimal;
            try {
                asDecimal = "0x" + Long.toHexString(Long.parseUnsignedLong(cleanAddress, 10));
            } catch (NumberFormatException e) {
                asDecimal = "too large for an address";
            }
            throw new IllegalArgumentException("Ambiguous address '" + cleanAddress +
                "': as hex it is 0x" + cleanAddress + ", as decimal it is " + asDecimal +
                ". Write the address with a 0x prefix.");
        }

        try {
            AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
            return defaultSpace.getAddress(Long.parseUnsignedLong(cleanAddress, 16));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Check if an address string is valid (parseable).
     *
     * @param program The Ghidra program to get the address space from
     * @param addressString The address string to validate
     * @return true if the address string can be parsed, false otherwise
     */
    public static boolean isValidAddress(Program program, String addressString) {
        try {
            return parseAddress(program, addressString) != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Resolve an address or symbol string to an Address object.
     * This method first attempts to find a symbol with the given name,
     * and if not found, falls back to parsing it as an address.
     *
     * @param program The Ghidra program to search in
     * @param addressOrSymbol The address string (with or without "0x") or symbol name
     * @return The resolved Address object, or null if neither symbol nor address is valid
     * @throws IllegalArgumentException when the string is no symbol and is an
     *         ambiguous address (see {@link #parseAddress})
     */
    public static Address resolveAddressOrSymbol(Program program, String addressOrSymbol) {
        if (addressOrSymbol == null || addressOrSymbol.trim().isEmpty()) {
            return null;
        }

        String input = addressOrSymbol.trim();

        // First, try to find it as a symbol
        SymbolTable symbolTable = program.getSymbolTable();
        List<Symbol> symbols = symbolTable.getLabelOrFunctionSymbols(input, null);

        if (!symbols.isEmpty()) {
            // Return the address of the first matching symbol
            return symbols.get(0).getAddress();
        }

        // Imports live in a library namespace (KERNEL32.DLL::IsDebuggerPresent),
        // which the global lookup above does not see.
        Address namespaced = resolveInAnyNamespace(symbolTable, input);
        if (namespaced != null) {
            return namespaced;
        }

        // A name something used to have, from the program's rename history.
        // Not for input written as an address: the history has a record for every
        // symbol ever named and is walked whole, which a plain address lookup
        // (most calls) must not pay for.
        List<Address> formerHolders = LOOKS_LIKE_ADDRESS.matcher(input).matches()
            ? List.of() : addressesFormerlyNamed(program, input);
        if (formerHolders.size() == 1) {
            noteStaleName(program, input, formerHolders.get(0));
            return formerHolders.get(0);
        }
        if (formerHolders.size() > 1) {
            return null; // two things had this name; formerNameHint says which
        }

        // A default function name carries its address. After a rename no
        // symbol has that name, but the function it named is still there.
        Address fromDefaultName = defaultFunctionNameAddress(program, input);
        if (fromDefaultName != null) {
            if (program.getFunctionManager().getFunctionAt(fromDefaultName) == null) {
                return null;
            }
            noteStaleName(program, input, fromDefaultName);
            return fromDefaultName;
        }
        if (DEFAULT_FUNCTION_NAME.matcher(input).matches()) {
            return null;
        }

        // If not found as a symbol, try to parse as an address
        Address parsed = parseAddress(program, input);
        if (parsed != null) {
            return parsed;
        }

        // An address with its space spelled out, as tools print external
        // locations ("EXTERNAL:00000012")
        return input.contains(":") ? program.getAddressFactory().getAddress(input) : null;
    }

    /**
     * A name that resolved although nothing has it now: what was asked for, the
     * current name of what it resolved to, and where that is.
     */
    public record StaleName(String asked, String nowNamed, String address) {}

    /**
     * Stale names resolved on this thread since the last {@link #takeStaleNames}.
     * The tool wrapper drains it around each call and puts the names in the
     * result, so a model that used an old name is told the current one.
     */
    private static final ThreadLocal<List<StaleName>> STALE_NAMES =
        ThreadLocal.withInitial(java.util.ArrayList::new);

    private static void noteStaleName(Program program, String asked, Address address) {
        Symbol current = program.getSymbolTable().getPrimarySymbol(address);
        if (current == null || current.getName().equals(asked)) {
            return;
        }
        StaleName note = new StaleName(asked, current.getName(), formatAddress(address));
        List<StaleName> notes = STALE_NAMES.get();
        if (!notes.contains(note)) {
            notes.add(note);
        }
    }

    /** The stale names resolved on this thread since the last call, which it clears. */
    public static List<StaleName> takeStaleNames() {
        List<StaleName> notes = new java.util.ArrayList<>(STALE_NAMES.get());
        STALE_NAMES.get().clear();
        return notes;
    }

    /**
     * Addresses of the symbols that were once renamed away from {@code name} and
     * still exist, from Ghidra's label history (it records every rename of a
     * label or function as "old to new").
     */
    public static List<Address> addressesFormerlyNamed(Program program, String name) {
        List<Address> addresses = new java.util.ArrayList<>();
        if (name == null || name.isBlank()) {
            return addresses;
        }
        String prefix = name.trim() + RENAME_SEPARATOR;
        SymbolTable symbolTable = program.getSymbolTable();
        java.util.Iterator<LabelHistory> history = symbolTable.getLabelHistory();
        while (history != null && history.hasNext()) {
            LabelHistory record = history.next();
            if (record.getActionID() != LabelHistory.RENAME ||
                    !record.getLabelString().startsWith(prefix)) {
                continue;
            }
            Address address = record.getAddress();
            if (!addresses.contains(address) && symbolTable.getPrimarySymbol(address) != null) {
                addresses.add(address);
            }
        }
        return addresses;
    }

    /** Hex with or without 0x, or an address with its space spelled out. */
    private static final java.util.regex.Pattern LOOKS_LIKE_ADDRESS =
        java.util.regex.Pattern.compile("(?:0[xX])?[0-9a-fA-F]+|[^:\\s]+:[0-9a-fA-F]+");

    /** How a rename record's label string joins the old and the new name. */
    private static final String RENAME_SEPARATOR = " to ";

    /**
     * For a "not found" error on a name that several things used to have: where
     * each is now. Empty when the name has no such history.
     */
    public static String formerNameHint(Program program, String name) {
        List<Address> holders = addressesFormerlyNamed(program, name);
        if (holders.size() < 2) {
            return "";
        }
        StringBuilder hint = new StringBuilder(" The name " + name.trim() +
            " was used earlier by more than one symbol, each renamed since:");
        for (int i = 0; i < holders.size(); i++) {
            Address address = holders.get(i);
            hint.append(i == 0 ? " " : ", ")
                .append(program.getSymbolTable().getPrimarySymbol(address).getName())
                .append(" (").append(formatAddress(address)).append(")");
        }
        return hint.append(". Use the current name or the address.").toString();
    }

    /** Ghidra's default function names: FUN_00401000, thunk_FUN_00401000. */
    private static final java.util.regex.Pattern DEFAULT_FUNCTION_NAME =
        java.util.regex.Pattern.compile("(?:thunk_)?FUN_([0-9a-fA-F]+)");

    /**
     * The address written in a default function name, or null when the string
     * is not one. Says nothing about whether a function is there.
     */
    public static Address defaultFunctionNameAddress(Program program, String name) {
        if (name == null) {
            return null;
        }
        java.util.regex.Matcher matcher = DEFAULT_FUNCTION_NAME.matcher(name.trim());
        if (!matcher.matches()) {
            return null;
        }
        try {
            return program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Long.parseUnsignedLong(matcher.group(1), 16));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * For a "function not found" error on a default function name: what is at
     * the address the name carries. Empty for any other string.
     */
    public static String missingDefaultFunctionHint(Program program, String name) {
        Address address = defaultFunctionNameAddress(program, name);
        if (address == null) {
            return "";
        }
        Function containing = program.getFunctionManager().getFunctionContaining(address);
        if (containing != null) {
            return " " + formatAddress(address) + " is inside " + containing.getName() + " (entry " +
                formatAddress(containing.getEntryPoint()) + "), not the start of a function." +
                " Use that function's name or entry address.";
        }
        return " No function starts at " + formatAddress(address) + ".";
    }

    /**
     * The address of a label or function named {@code name} in any namespace,
     * preferring one in memory over an external location; null when none exists.
     */
    private static Address resolveInAnyNamespace(SymbolTable symbolTable, String name) {
        SymbolIterator symbols = symbolTable.getSymbols(name);
        if (symbols == null) {
            return null;
        }
        Address external = null;
        while (symbols.hasNext()) {
            Symbol symbol = symbols.next();
            SymbolType type = symbol.getSymbolType();
            if (type != SymbolType.LABEL && type != SymbolType.FUNCTION) {
                continue;
            }
            if (!symbol.isExternal()) {
                return symbol.getAddress();
            }
            if (external == null) {
                external = symbol.getAddress();
            }
        }
        return external;
    }

    /**
     * Get the function containing the given address.
     *
     * @param program The Ghidra program
     * @param address The address to check
     * @return The containing function, or null if the address is not within a function
     */
    public static Function getContainingFunction(Program program, Address address) {
        if (program == null || address == null) {
            return null;
        }

        return program.getFunctionManager().getFunctionContaining(address);
    }

    /**
     * Get the data item containing or starting at the given address.
     *
     * @param program The Ghidra program
     * @param address The address to check
     * @return The data at or containing the address, or null if no data exists there
     */
    public static Data getContainingData(Program program, Address address) {
        if (program == null || address == null) {
            return null;
        }

        Listing listing = program.getListing();

        // First check if there's data exactly at this address
        Data data = listing.getDataAt(address);
        if (data != null) {
            return data;
        }

        // If not, check if this address is within a larger data structure
        return listing.getDataContaining(address);
    }

    /**
     * Check if an address could be an undefined function location.
     * An address is considered an undefined function location if:
     * - It's not inside a defined function
     * - It's in executable memory
     * - There's a valid instruction at that address
     *
     * This is useful for providing helpful error messages when users try to
     * modify variables at an address that has code but no defined function.
     *
     * @param program The Ghidra program
     * @param addressOrSymbol The address string or symbol name to check
     * @return true if this appears to be an undefined function location
     */
    public static boolean isUndefinedFunctionAddress(Program program, String addressOrSymbol) {
        if (program == null || addressOrSymbol == null || addressOrSymbol.trim().isEmpty()) {
            return false;
        }

        Address address = resolveAddressOrSymbol(program, addressOrSymbol);
        if (address == null) {
            return false;
        }

        return isUndefinedFunctionAddress(program, address);
    }

    /**
     * Check if an address could be an undefined function location.
     * An address is considered an undefined function location if:
     * - It's not inside a defined function
     * - It's in executable memory
     * - There's a valid instruction at that address
     *
     * @param program The Ghidra program
     * @param address The address to check
     * @return true if this appears to be an undefined function location
     */
    public static boolean isUndefinedFunctionAddress(Program program, Address address) {
        if (program == null || address == null) {
            return false;
        }

        // Check if there's already a defined function containing this address
        if (program.getFunctionManager().getFunctionContaining(address) != null) {
            return false;
        }

        // Check if it's in executable memory
        MemoryBlock block = program.getMemory().getBlock(address);
        if (block == null || !block.isExecute()) {
            return false;
        }

        // Check if there's an instruction at the address
        Instruction instr = program.getListing().getInstructionAt(address);
        return instr != null;
    }
}