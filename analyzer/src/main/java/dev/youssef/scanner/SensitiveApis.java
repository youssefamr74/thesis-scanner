package dev.youssef.scanner;

import java.util.List;

/**
 * The first version of the behavioural taxonomy: which Java API calls count as "sensitive".
 * Each rule matches an owner class (internal name, with slashes) and a method name.
 * This list will grow into the feature groups in the thesis plan.
 */
final class SensitiveApis {

    private record Rule(String category, String owner, String method) {
        boolean matches(String o, String m) {
            return o.equals(owner) && (method.equals("*") || m.equals(method));
        }
    }

    private static final List<Rule> RULES = List.of(
            // Running system commands
            new Rule("process", "java/lang/Runtime", "exec"),
            new Rule("process", "java/lang/ProcessBuilder", "start"),

            // Network
            new Rule("network", "java/net/Socket", "<init>"),
            new Rule("network", "java/net/DatagramSocket", "<init>"),
            new Rule("network", "java/net/URL", "openConnection"),
            new Rule("network", "java/net/URL", "openStream"),
            new Rule("network", "java/net/http/HttpClient", "send"),
            new Rule("network", "java/net/http/HttpClient", "sendAsync"),
            new Rule("network", "java/net/InetAddress", "getByName"),
            new Rule("network", "java/net/InetAddress", "getAllByName"),

            // Reflection
            new Rule("reflection", "java/lang/Class", "forName"),
            new Rule("reflection", "java/lang/reflect/Method", "invoke"),
            new Rule("reflection", "java/lang/reflect/Method", "setAccessible"),
            new Rule("reflection", "java/lang/reflect/Field", "setAccessible"),
            new Rule("reflection", "java/lang/reflect/Constructor", "setAccessible"),
            new Rule("reflection", "java/lang/reflect/AccessibleObject", "setAccessible"),

            // Loading classes at runtime
            new Rule("classloading", "java/net/URLClassLoader", "<init>"),
            new Rule("classloading", "java/lang/ClassLoader", "defineClass"),
            new Rule("classloading", "java/lang/invoke/MethodHandles$Lookup", "defineClass"),

            // Hidden data
            new Rule("decoding", "java/util/Base64$Decoder", "decode"),
            new Rule("crypto", "javax/crypto/Cipher", "getInstance"),

            // Reading the environment (secrets, home folder)
            new Rule("environment", "java/lang/System", "getenv"),
            new Rule("environment", "java/lang/System", "getProperty"),

            // Native code
            new Rule("native", "java/lang/System", "load"),
            new Rule("native", "java/lang/System", "loadLibrary"),
            new Rule("native", "java/lang/Runtime", "load"),
            new Rule("native", "java/lang/Runtime", "loadLibrary"),

            // Running scripts
            new Rule("scripting", "javax/script/ScriptEngineManager", "<init>"),

            // Deserialisation
            new Rule("deserialization", "java/io/ObjectInputStream", "readObject"),

            // Writing files
            new Rule("file-write", "java/io/FileOutputStream", "<init>"),
            new Rule("file-write", "java/nio/file/Files", "write"),
            new Rule("file-write", "java/nio/file/Files", "writeString"),
            new Rule("file-write", "java/nio/file/Files", "newOutputStream"),

            // Reading files (secrets such as SSH keys or tokens are read this way)
            new Rule("file-read", "java/io/FileInputStream", "<init>"),
            new Rule("file-read", "java/io/FileReader", "<init>"),
            new Rule("file-read", "java/nio/file/Files", "readAllBytes"),
            new Rule("file-read", "java/nio/file/Files", "readString"),
            new Rule("file-read", "java/nio/file/Files", "readAllLines"),
            new Rule("file-read", "java/nio/file/Files", "newInputStream")
    );

    /** Every category, in a fixed order. The feature CSV columns follow this order. */
    static final List<String> CATEGORIES = List.of(
            "process", "network", "reflection", "classloading", "decoding", "crypto",
            "environment", "native", "scripting", "deserialization", "file-write", "file-read");

    private SensitiveApis() {}

    /** Returns the category name, or null if the call is not sensitive. */
    static String categoryOf(String owner, String method) {
        for (Rule r : RULES) {
            if (r.matches(owner, method)) return r.category();
        }
        return null;
    }
}
