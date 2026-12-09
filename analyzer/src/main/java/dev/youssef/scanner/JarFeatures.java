package dev.youssef.scanner;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Turns one JAR into one row of numbers (features) for the Random Forest.
 *
 * Feature groups (same as the thesis plan):
 *   1. Sensitive API calls per category
 *   2. Execution context: where the call sits (static initialiser, constructor, auto-run code)
 *   3. Combinations of categories inside one method
 *   4. Strings: entropy, Base64-like text, IPs, URLs, suspicious hosts and paths
 *   5. Structure: size and obfuscation signals
 *   6. Non-class content: nested JARs, native libraries, executables, scripts, manifest entries
 */
final class JarFeatures {

    private static final List<String> CATS = SensitiveApis.CATEGORIES;

    /** Pairs of categories that are suspicious when they appear in the same method. */
    private static final String[][] COMBOS = {
            {"environment", "network"},     // read secrets or env vars, then send them
            {"file-read", "network"},       // read a file (e.g. a key), then send it
            {"network", "process"},         // download, then run a command
            {"network", "classloading"},    // download code, then load it
            {"decoding", "classloading"},   // decode hidden bytes, then load them as a class
            {"decoding", "process"},        // decode a hidden command, then run it
            {"decoding", "reflection"},     // decode a hidden class/method name, then call it
    };

    private static final Pattern BASE64_LIKE = Pattern.compile("^[A-Za-z0-9+/]{40,}={0,2}$");
    private static final Pattern IPV4 = Pattern.compile("\\b(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}\\b");
    private static final List<String> SUSPICIOUS_HOSTS = List.of(
            "duckdns.org", "ngrok", "pastebin.com", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
            "api.telegram.org", "transfer.sh", "requestbin", "interact.sh", "oast.", "burpcollaborator");
    private static final List<String> SENSITIVE_PATHS = List.of(
            ".ssh", "id_rsa", ".aws/credentials", ".m2/settings.xml", "settings-security.xml", ".npmrc",
            ".git-credentials", ".gitconfig", ".kube/config", ".docker/config.json", "/etc/passwd",
            "/etc/shadow", ".bash_history");
    private static final List<String> SHELL_STRINGS = List.of("cmd.exe", "/bin/sh", "/bin/bash", "powershell");

    /** Dangerous classes, as malware writes them when it hides a call behind reflection. */
    private static final Set<String> SENSITIVE_CLASS_NAMES = Set.of(
            "java.lang.Runtime", "java.lang.ProcessBuilder", "java.lang.ClassLoader", "java.net.URLClassLoader",
            "java.net.Socket", "java.net.URL", "java.net.HttpURLConnection", "java.net.http.HttpClient",
            "javax.crypto.Cipher", "java.util.Base64", "javax.script.ScriptEngineManager", "sun.misc.Unsafe",
            "java.lang.invoke.MethodHandles");
    /** Dangerous methods. Must match the whole string, so "exec" inside a sentence does not count. */
    private static final Set<String> SENSITIVE_METHOD_NAMES = Set.of(
            "exec", "getRuntime", "defineClass", "openConnection", "openStream", "loadLibrary", "getenv", "getDecoder");

    /** "java/lang/Runtime" and "Ljava/lang/Runtime;" both become "java.lang.Runtime". */
    private static String asClassName(String s) {
        String t = s.trim();
        if (t.startsWith("L") && t.endsWith(";")) t = t.substring(1, t.length() - 1);
        return t.replace('/', '.');
    }

    static boolean isSensitiveName(String s) {
        return SENSITIVE_CLASS_NAMES.contains(asClassName(s)) || SENSITIVE_METHOD_NAMES.contains(s.trim());
    }

    private JarFeatures() {}

    static Map<String, Number> extract(String jarPath) throws IOException {
        try (ZipFile zip = new ZipFile(jarPath)) {
            List<? extends ZipEntry> entries = Collections.list(zip.entries());

            // ---------- Pass 1: everything that is not a .class file ----------
            Set<String> autorunClasses = new HashSet<>();  // classes the JVM or Spring starts by itself
            int nestedJars = 0, nativeLibs = 0, executables = 0, scripts = 0, serviceFiles = 0;
            boolean springAutoConfig = false, hasMainClass = false, hasAgent = false;

            for (ZipEntry e : entries) {
                if (e.isDirectory()) continue;
                String name = e.getName();
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".class")) continue;

                if (lower.endsWith(".jar") || lower.endsWith(".war")) nestedJars++;
                else if (endsWithAny(lower, ".so", ".dll", ".dylib", ".jnilib")) nativeLibs++;
                else if (lower.endsWith(".exe")) executables++;
                else if (endsWithAny(lower, ".js", ".sh", ".bat", ".cmd", ".ps1", ".py", ".vbs")) scripts++;

                if (name.startsWith("META-INF/services/")) {
                    serviceFiles++;
                    autorunClasses.addAll(readClassList(zip, e));
                } else if (name.equals("META-INF/spring.factories")) {
                    springAutoConfig = true;
                    autorunClasses.addAll(readSpringFactories(zip, e));
                } else if (name.startsWith("META-INF/spring/") && name.endsWith(".imports")) {
                    springAutoConfig = true;
                    autorunClasses.addAll(readClassList(zip, e));
                }
            }

            ZipEntry mfEntry = zip.getEntry("META-INF/MANIFEST.MF");
            if (mfEntry != null) {
                try (InputStream in = zip.getInputStream(mfEntry)) {
                    Attributes a = new Manifest(in).getMainAttributes();
                    hasMainClass = a.getValue("Main-Class") != null;
                    for (String key : List.of("Premain-Class", "Agent-Class", "Launcher-Agent-Class")) {
                        String agentClass = a.getValue(key);
                        if (agentClass != null) {
                            hasAgent = true;
                            autorunClasses.add(agentClass.trim().replace('.', '/'));
                        }
                    }
                } catch (IOException ignored) {
                    // a broken manifest is not fatal
                }
            }

            // ---------- Pass 2: the classes ----------
            int n = CATS.size();
            long[] catTotal = new long[n], catClinit = new long[n], catInit = new long[n], catAutorun = new long[n];
            long[] comboCount = new long[COMBOS.length];
            boolean[] catInAnyClinit = new boolean[n];
            int classes = 0, methods = 0, namedMethods = 0, shortClassNames = 0, shortMethodNames = 0, clinits = 0;
            long calls = 0, instructions = 0, reflectionHidden = 0;
            StringStats strings = new StringStats();

            for (ZipEntry e : entries) {
                String name = e.getName();
                if (!name.endsWith(".class") || name.endsWith("module-info.class")) continue;
                if (name.startsWith("META-INF/versions/")) continue;  // copies for other Java versions
                ClassNode cls = readClass(zip, e);
                if (cls == null) continue;

                classes++;
                String simple = simpleName(cls.name);
                boolean anonymous = simple.chars().allMatch(Character::isDigit);  // Foo$1 is normal Java
                if (!anonymous && simple.length() <= 2) shortClassNames++;
                boolean autorunClass = autorunClasses.contains(cls.name);

                for (FieldNode field : cls.fields) {
                    if (field.value instanceof String s) strings.add(s);
                }

                for (MethodNode m : cls.methods) {
                    methods++;
                    boolean isClinit = m.name.equals("<clinit>");
                    boolean isInit = m.name.equals("<init>");
                    if (isClinit) clinits++;
                    if (!isClinit && !isInit) {
                        namedMethods++;
                        if (m.name.length() <= 2) shortMethodNames++;
                    }
                    boolean autorun = isClinit || autorunClass || hasPostConstruct(m);
                    instructions += m.instructions.size();

                    boolean[] seen = new boolean[n];
                    boolean hasSensitiveName = false;  // a dangerous class/method name written as a string
                    for (AbstractInsnNode insn : m.instructions) {
                        if (insn instanceof MethodInsnNode call) {
                            calls++;
                            String cat = SensitiveApis.categoryOf(call.owner, call.name);
                            if (cat == null) continue;
                            int i = CATS.indexOf(cat);
                            catTotal[i]++;
                            if (isClinit) catClinit[i]++;
                            if (isInit) catInit[i]++;
                            if (autorun) catAutorun[i]++;
                            seen[i] = true;
                        } else if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                            strings.add(s);
                            if (isSensitiveName(s)) hasSensitiveName = true;
                        } else if (insn instanceof InvokeDynamicInsnNode indy) {
                            // Java 9+ compiles "a" + b into invokedynamic; the constant text is a
                            // "recipe" argument where \u0001 marks each variable. Keep the text.
                            for (Object arg : indy.bsmArgs) {
                                if (arg instanceof String s) {
                                    String text = s.replace("\u0001", "").replace("\u0002", "");
                                    if (!text.isEmpty()) strings.add(text);
                                    if (isSensitiveName(text)) hasSensitiveName = true;
                                }
                            }
                        }
                    }

                    for (int c = 0; c < COMBOS.length; c++) {
                        if (seen[CATS.indexOf(COMBOS[c][0])] && seen[CATS.indexOf(COMBOS[c][1])]) comboCount[c]++;
                    }
                    // The hiding trick: reflection plus a dangerous name in the same method
                    if (hasSensitiveName && seen[CATS.indexOf("reflection")]) reflectionHidden++;
                    if (isClinit) {
                        for (int i = 0; i < n; i++) if (seen[i]) catInAnyClinit[i] = true;
                    }
                }
            }

            // ---------- Build the row (always the same columns, in the same order) ----------
            Map<String, Number> f = new LinkedHashMap<>();

            // Group 5: structure
            f.put("n_classes", classes);
            f.put("n_methods", methods);
            f.put("n_calls", calls);
            f.put("mean_method_size", methods == 0 ? 0.0 : (double) instructions / methods);
            f.put("share_short_class_names", classes == 0 ? 0.0 : (double) shortClassNames / classes);
            f.put("share_short_method_names", namedMethods == 0 ? 0.0 : (double) shortMethodNames / namedMethods);
            f.put("share_classes_with_clinit", classes == 0 ? 0.0 : (double) clinits / classes);

            // Groups 1 and 2: sensitive calls per category and where they run
            for (int i = 0; i < n; i++) {
                String c = CATS.get(i).replace('-', '_');
                f.put("api_" + c, catTotal[i]);
                f.put("api_" + c + "_in_clinit", catClinit[i]);
                f.put("api_" + c + "_in_constructor", catInit[i]);
                f.put("api_" + c + "_in_autorun", catAutorun[i]);
            }
            int distinctInClinit = 0;
            for (boolean b : catInAnyClinit) if (b) distinctInClinit++;
            f.put("n_categories_in_clinit", distinctInClinit);

            // Group 3: combinations inside one method
            for (int c = 0; c < COMBOS.length; c++) {
                f.put("combo_" + COMBOS[c][0].replace('-', '_') + "_" + COMBOS[c][1].replace('-', '_'), comboCount[c]);
            }
            f.put("combo_reflection_sensitive_name", reflectionHidden);

            // Group 4: strings
            strings.writeTo(f);

            // Group 6: non-class content and manifest
            f.put("n_nested_jars", nestedJars);
            f.put("n_native_libs", nativeLibs);
            f.put("n_executables", executables);
            f.put("n_scripts", scripts);
            f.put("n_service_files", serviceFiles);
            f.put("n_autorun_classes", autorunClasses.size());
            f.put("has_spring_autoconfig", springAutoConfig ? 1 : 0);
            f.put("has_main_class", hasMainClass ? 1 : 0);
            f.put("has_java_agent", hasAgent ? 1 : 0);
            return f;
        }
    }

    // ---------------------------------------------------------------------------------------------

    /** Collects statistics over every string constant in the JAR. */
    private static final class StringStats {
        long total, measured, highEntropy, base64Like, ips, urls, suspiciousHosts, sensitivePaths, shell;
        long sensitiveClassNames, sensitiveMethodNames;
        double entropySum, entropyMax;

        void add(String s) {
            total++;
            String lower = s.toLowerCase(Locale.ROOT);
            if (s.length() >= 8) {
                double h = shannonEntropy(s);
                measured++;
                entropySum += h;
                entropyMax = Math.max(entropyMax, h);
                if (s.length() >= 20 && h >= 4.5) highEntropy++;
            }
            if (BASE64_LIKE.matcher(s).matches()) base64Like++;
            if (IPV4.matcher(s).find()) ips++;
            if (lower.contains("http://") || lower.contains("https://")) urls++;
            if (containsAny(lower, SUSPICIOUS_HOSTS)) suspiciousHosts++;
            if (containsAny(lower, SENSITIVE_PATHS)) sensitivePaths++;
            if (containsAny(lower, SHELL_STRINGS)) shell++;
            if (SENSITIVE_CLASS_NAMES.contains(asClassName(s))) sensitiveClassNames++;
            if (SENSITIVE_METHOD_NAMES.contains(s.trim())) sensitiveMethodNames++;
        }

        void writeTo(Map<String, Number> f) {
            f.put("n_strings", total);
            f.put("string_entropy_mean", measured == 0 ? 0.0 : entropySum / measured);
            f.put("string_entropy_max", entropyMax);
            f.put("n_high_entropy_strings", highEntropy);
            f.put("n_base64_like_strings", base64Like);
            f.put("n_ip_strings", ips);
            f.put("n_url_strings", urls);
            f.put("n_suspicious_host_strings", suspiciousHosts);
            f.put("n_sensitive_path_strings", sensitivePaths);
            f.put("n_shell_strings", shell);
            f.put("n_sensitive_class_strings", sensitiveClassNames);
            f.put("n_sensitive_method_strings", sensitiveMethodNames);
        }
    }

    static double shannonEntropy(String s) {
        Map<Character, Integer> counts = new LinkedHashMap<>();
        for (char ch : s.toCharArray()) counts.merge(ch, 1, Integer::sum);
        double h = 0;
        for (int count : counts.values()) {
            double p = (double) count / s.length();
            h -= p * (Math.log(p) / Math.log(2));
        }
        return h;
    }

    private static boolean hasPostConstruct(MethodNode m) {
        return hasAnnotation(m.visibleAnnotations) || hasAnnotation(m.invisibleAnnotations);
    }

    private static boolean hasAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode a : annotations) {
            if (a.desc.equals("Ljakarta/annotation/PostConstruct;") || a.desc.equals("Ljavax/annotation/PostConstruct;")) {
                return true;
            }
        }
        return false;
    }

    private static ClassNode readClass(ZipFile zip, ZipEntry entry) {
        try (InputStream in = zip.getInputStream(entry)) {
            ClassNode node = new ClassNode();
            new ClassReader(in).accept(node, ClassReader.SKIP_FRAMES);
            return node;
        } catch (Exception e) {
            return null;  // broken or unusual class file: skip it
        }
    }

    /** One class name per line, "#" starts a comment (META-INF/services and Spring .imports files). */
    private static List<String> readClassList(ZipFile zip, ZipEntry entry) {
        List<String> names = new ArrayList<>();
        for (String line : readLines(zip, entry)) {
            line = line.split("#", 2)[0].trim();
            if (!line.isEmpty()) names.add(line.replace('.', '/'));
        }
        return names;
    }

    /** spring.factories is a properties file: key=ClassA,ClassB with "\" line continuations. */
    private static List<String> readSpringFactories(ZipFile zip, ZipEntry entry) {
        List<String> names = new ArrayList<>();
        String all = String.join("\n", readLines(zip, entry)).replace("\\\n", "");
        for (String line : all.split("\n")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#") || !line.contains("=")) continue;
            for (String cls : line.substring(line.indexOf('=') + 1).split(",")) {
                if (!cls.isBlank()) names.add(cls.trim().replace('.', '/'));
            }
        }
        return names;
    }

    private static List<String> readLines(ZipFile zip, ZipEntry entry) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(zip.getInputStream(entry), StandardCharsets.UTF_8))) {
            return r.lines().toList();
        } catch (Exception e) {
            return List.of();
        }
    }

    private static String simpleName(String internalName) {
        String s = internalName.substring(internalName.lastIndexOf('/') + 1);
        return s.substring(s.lastIndexOf('$') + 1);
    }

    private static boolean endsWithAny(String s, String... suffixes) {
        for (String x : suffixes) if (s.endsWith(x)) return true;
        return false;
    }

    private static boolean containsAny(String s, List<String> needles) {
        for (String x : needles) if (s.contains(x)) return true;
        return false;
    }
}
