package reva.util;

import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.FunctionDefinition;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;
import java.util.Optional;

import generic.jar.ResourceFile;
import ghidra.app.services.DataTypeQueryService;
import ghidra.framework.Application;
import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataTypePath;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Opens the data type archives Ghidra ships (Win32 and C library) read-only so
 * C parsing can resolve names such as HANDLE, DWORD and size_t that the
 * program's own data type manager does not contain. Archives are opened once
 * per JVM and shared; a missing archive is skipped with a log line.
 */
public final class TypeArchives {

    private static final String MODULE = "Base";
    private static final Map<String, Optional<DataTypeManager>> CACHE = new ConcurrentHashMap<>();

    private TypeArchives() {
    }

    /**
     * Archives that fit the program: the Win32 archive (by pointer size) for a
     * Windows compiler spec, then the C library archive.
     */
    public static DataTypeManager[] forProgram(Program program) {
        boolean is64 = program.getDefaultPointerSize() > 4;
        List<DataTypeManager> result = new ArrayList<>();
        String compilerId = program.getCompilerSpec().getCompilerSpecID().getIdAsString();
        if ("windows".equalsIgnoreCase(compilerId)) {
            open(is64 ? "typeinfo/win32/windows_vs12_64.gdt" : "typeinfo/win32/windows_vs12_32.gdt")
                .ifPresent(result::add);
        }
        open(is64 ? "typeinfo/generic/generic_clib_64.gdt" : "typeinfo/generic/generic_clib.gdt")
            .ifPresent(result::add);
        return result.toArray(new DataTypeManager[0]);
    }

    /** Archives used when no program is named: 64-bit Win32 and C library. */
    public static DataTypeManager[] defaults() {
        List<DataTypeManager> result = new ArrayList<>();
        open("typeinfo/win32/windows_vs12_64.gdt").ifPresent(result::add);
        open("typeinfo/generic/generic_clib_64.gdt").ifPresent(result::add);
        return result.toArray(new DataTypeManager[0]);
    }

    /**
     * Datatype lookup for C parsers: the program's own types first, then the
     * archives that fit the program. Lets signature parsing resolve names such as
     * {@code HANDLE}, {@code FILE} and {@code size_t} that the program itself
     * does not contain.
     */
    public static DataTypeQueryService queryService(Program program) {
        return new ArchiveQueryService(program.getDataTypeManager(), forProgram(program), true);
    }

    /**
     * Lookup limited to one manager, for a parser that reads from that manager.
     * Its only job is to choose when the manager holds several types of the same
     * name (an archive has both the typedef {@code FARPROC} and a function
     * definition of that name): without a service the parser gives up.
     */
    public static DataTypeQueryService chooser(DataTypeManager manager) {
        return new ArchiveQueryService(manager, new DataTypeManager[0], false);
    }

    /** Most names a "similar types" hint lists. */
    public static final int MAX_SIMILAR_NAMES = 5;

    /** A name shorter than this is matched whole only: "it" is inside thousands of names. */
    private static final int MIN_CONTAINED_LENGTH = 4;

    /**
     * Names of existing types that resemble a type name that did not resolve,
     * best first: the program's own types and the archives that fit it.
     *
     * Recovered and extracted types often differ from the name a model writes
     * only in decoration ({@code _curl}, {@code tagPOINT}, {@code size_t} against
     * {@code curl}, {@code POINT}, {@code SIZE}). Names are compared without
     * case, surrounding underscores, a {@code tag} prefix or a {@code _t} suffix;
     * a longer name that contains the asked one ranks after an equal one.
     *
     * @param typeText the unresolved type as written, e.g. {@code "struct curl *"}
     * @param max most names to return
     */
    public static List<String> similarTypeNames(Program program, String typeText, int max) {
        String base = baseTypeName(typeText);
        String wanted = comparisonKey(base);
        if (wanted.isEmpty() || max <= 0) {
            return List.of();
        }
        // name -> score; lower is closer. Program types are scored before the
        // archives so a program type keeps its place on a tie.
        Map<String, Integer> scores = new java.util.LinkedHashMap<>();
        List<DataTypeManager> managers = new ArrayList<>();
        managers.add(program.getDataTypeManager());
        managers.addAll(List.of(forProgram(program)));
        int rank = 0;
        for (DataTypeManager manager : managers) {
            List<DataType> types = new ArrayList<>();
            manager.getAllDataTypes(types);
            for (DataType dataType : types) {
                if (dataType instanceof Pointer || dataType instanceof Array ||
                        dataType instanceof FunctionDefinition) {
                    continue;
                }
                String name = dataType.getName();
                if (name.equals(base) || scores.containsKey(name)) {
                    continue;
                }
                int score = similarity(wanted, comparisonKey(name));
                if (score >= 0) {
                    scores.put(name, score * 2 + rank);
                }
            }
            rank = 1;
        }
        List<String> names = new ArrayList<>(scores.keySet());
        names.sort(Comparator.<String>comparingInt(scores::get).thenComparing(Comparator.naturalOrder()));
        return names.size() > max ? new ArrayList<>(names.subList(0, max)) : names;
    }

    /** {@code "struct curl *"} and {@code "curl[4]"} are both about {@code curl}. */
    private static String baseTypeName(String typeText) {
        if (typeText == null) {
            return "";
        }
        String text = typeText.replaceAll("\\[[^\\]]*\\]", " ").replace('*', ' ').trim();
        text = text.replaceFirst("^(?:struct|union|enum|class)\\s+", "");
        int space = text.lastIndexOf(' ');
        return space >= 0 ? text.substring(space + 1) : text;
    }

    private static String comparisonKey(String name) {
        String key = name.replaceAll("^_+|_+$", "");
        if (key.length() > 3 && key.startsWith("tag") && Character.isUpperCase(key.charAt(3))) {
            key = key.substring(3);
        }
        key = key.toLowerCase(java.util.Locale.ROOT);
        if (key.length() > 2 && key.endsWith("_t")) {
            key = key.substring(0, key.length() - 2);
        }
        return key;
    }

    /** 0 for equal keys, 1 + the extra length when the candidate contains the asked name, else -1. */
    private static int similarity(String wanted, String candidate) {
        if (candidate.isEmpty()) {
            return -1;
        }
        if (candidate.equals(wanted)) {
            return 0;
        }
        // Only a candidate that contains the whole asked name: the other way
        // round ("entry" for "ImportEntry") suggests unrelated types.
        if (wanted.length() >= MIN_CONTAINED_LENGTH && candidate.contains(wanted)) {
            return 1 + candidate.length() - wanted.length();
        }
        return -1;
    }

    /**
     * What to tell a model when a type name did not resolve: existing types of
     * similar name, if any, and the tool that creates a type.
     */
    public static String missingTypeHint(Program program, String typeText) {
        StringBuilder hint = new StringBuilder();
        List<String> similar = program == null ? List.of()
            : similarTypeNames(program, typeText, MAX_SIMILAR_NAMES);
        if (!similar.isEmpty()) {
            hint.append(" Existing types with similar names: ").append(String.join(", ", similar))
                .append(". Use one of these if it is the type you mean.");
        }
        hint.append(" If the type does not exist yet, define it with parse-c-structure.");
        return hint.toString();
    }

    /**
     * Sort order for the parser's name lookup: case- and space-insensitive name
     * ordering, with manager and category as tie-breakers. The parser
     * binary-searches this list with a space-insensitive, case-insensitive
     * comparator, so the primary key must match that comparison.
     */
    private static final Comparator<DataType> TYPE_ORDER = (a, b) -> {
        String aName = withoutSpaces(a.getName());
        String bName = withoutSpaces(b.getName());
        int result = aName.compareToIgnoreCase(bName);
        if (result != 0) {
            return result;
        }
        result = aName.compareTo(bName);
        if (result != 0) {
            return -result;
        }
        result = managerName(a).compareToIgnoreCase(managerName(b));
        if (result != 0) {
            return result;
        }
        return a.getCategoryPath().getPath().compareToIgnoreCase(b.getCategoryPath().getPath());
    };

    private static final Comparator<CategoryPath> CATEGORY_ORDER = (a, b) -> {
        int result = a.getName().compareToIgnoreCase(b.getName());
        if (result != 0) {
            return result;
        }
        result = a.getName().compareTo(b.getName());
        if (result != 0) {
            return -result;
        }
        return a.getPath().compareToIgnoreCase(b.getPath());
    };

    private static String withoutSpaces(String name) {
        return name.replace(" ", "");
    }

    private static String managerName(DataType dataType) {
        DataTypeManager manager = dataType.getDataTypeManager();
        return manager != null ? manager.getName() : "";
    }

    private static final class ArchiveQueryService implements DataTypeQueryService {
        private final DataTypeManager programTypes;
        private final DataTypeManager[] archives;
        private final boolean listAllTypes;
        private List<DataType> sortedTypes;

        ArchiveQueryService(DataTypeManager programTypes, DataTypeManager[] archives,
                boolean listAllTypes) {
            this.programTypes = programTypes;
            this.archives = archives;
            this.listAllTypes = listAllTypes;
        }

        @Override
        public List<DataType> getSortedDataTypeList() {
            if (!listAllTypes) {
                return List.of();
            }
            if (sortedTypes == null) {
                List<DataType> types = new ArrayList<>();
                programTypes.getAllDataTypes(types);
                for (DataTypeManager archive : archives) {
                    archive.getAllDataTypes(types);
                }
                types.sort(TYPE_ORDER);
                sortedTypes = types;
            }
            return sortedTypes;
        }

        @Override
        public List<CategoryPath> getSortedCategoryPathList() {
            Set<CategoryPath> paths = new HashSet<>();
            collectCategories(programTypes.getRootCategory(), paths);
            for (DataTypeManager archive : archives) {
                collectCategories(archive.getRootCategory(), paths);
            }
            List<CategoryPath> result = new ArrayList<>(paths);
            result.sort(CATEGORY_ORDER);
            return result;
        }

        private static void collectCategories(Category category, Set<CategoryPath> paths) {
            paths.add(category.getCategoryPath());
            for (Category child : category.getCategories()) {
                collectCategories(child, paths);
            }
        }

        @Override
        @Deprecated
        @SuppressWarnings("removal")
        public DataType getDataType(String filterText) {
            return promptForDataType(filterText);
        }

        @Override
        public DataType promptForDataType(String filterText) {
            if (filterText == null || filterText.isBlank()) {
                return null;
            }
            // Prefer a type the program already owns over an archive copy.
            List<DataType> programMatches = new ArrayList<>();
            programTypes.findDataTypes(filterText, programMatches);
            if (!programMatches.isEmpty()) {
                // Several of one name: take the same one every time, the type in
                // the shallowest category (the typedef, not its function definition).
                programMatches.sort(TYPE_ORDER);
                return programMatches.get(0);
            }
            // A name spelled exactly as asked wins over one that differs in case:
            // SOCKET is the handle type, socket the function.
            String wanted = withoutSpaces(filterText);
            DataType differsInCase = null;
            for (DataType dataType : getSortedDataTypeList()) {
                String name = withoutSpaces(dataType.getName());
                if (name.equals(wanted)) {
                    return dataType;
                }
                if (differsInCase == null && name.equalsIgnoreCase(wanted)) {
                    differsInCase = dataType;
                }
            }
            return differsInCase;
        }

        @Override
        public List<DataType> findDataTypes(String name, TaskMonitor monitor) {
            List<DataType> result = new ArrayList<>();
            programTypes.findDataTypes(name, result);
            for (DataTypeManager archive : archives) {
                archive.findDataTypes(name, result);
            }
            return result;
        }

        @Override
        public List<DataType> getDataTypesByPath(DataTypePath path) {
            List<DataType> result = new ArrayList<>();
            DataType programType = programTypes.getDataType(path);
            if (programType != null) {
                result.add(programType);
            }
            for (DataTypeManager archive : archives) {
                DataType dataType = archive.getDataType(path);
                if (dataType != null) {
                    result.add(dataType);
                }
            }
            return result;
        }

        @Override
        public DataType getProgramDataTypeByPath(DataTypePath path) {
            return programTypes.getDataType(path);
        }
    }

    private static Optional<DataTypeManager> open(String relativePath) {
        return CACHE.computeIfAbsent(relativePath, path -> {
            try {
                ResourceFile file = Application.getModuleDataFile(MODULE, path);
                return Optional.of(FileDataTypeManager.openFileArchive(file, false));
            } catch (Exception e) {
                Msg.warn(TypeArchives.class, "Type archive " + path + " unavailable, skipping: " + e);
                return Optional.empty();
            }
        });
    }
}
