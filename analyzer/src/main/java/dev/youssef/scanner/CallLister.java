package dev.youssef.scanner;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Step 1 of the analyser: open a JAR, read every class with ASM,
 * and list the method calls inside it.
 *
 * Usage:
 *   java -jar scanner.jar some-library.jar          summary + sensitive calls
 *   java -jar scanner.jar some-library.jar --all    every single call
 */
public class CallLister {

    /** One method call found in the bytecode. */
    record Call(String inClass, String inMethod, String owner, String name) {
        String target() { return owner.replace('/', '.') + "." + name; }
        String where()  { return inClass.replace('/', '.') + "." + inMethod; }
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("Usage: java -jar scanner.jar <file.jar> [--all]");
            System.exit(1);
        }
        String jarPath = args[0];
        boolean printAll = args.length > 1 && args[1].equals("--all");

        List<Call> calls = new ArrayList<>();
        int classCount = 0;
        int methodCount = 0;

        try (ZipFile jar = new ZipFile(jarPath)) {
            Enumeration<? extends ZipEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class") || entry.getName().endsWith("module-info.class")) {
                    continue;
                }
                ClassNode cls = readClass(jar, entry);
                if (cls == null) continue;
                classCount++;

                for (MethodNode method : cls.methods) {
                    methodCount++;
                    for (AbstractInsnNode insn : method.instructions) {
                        if (insn instanceof MethodInsnNode call) {
                            calls.add(new Call(cls.name, method.name, call.owner, call.name));
                        }
                    }
                }
            }
        }

        if (printAll) {
            for (Call c : calls) {
                System.out.println(c.where() + "  ->  " + c.target());
            }
            return;
        }

        printSummary(jarPath, classCount, methodCount, calls);
    }

    /** Reads one .class file into an ASM ClassNode. Returns null if the bytes are broken. */
    private static ClassNode readClass(ZipFile jar, ZipEntry entry) {
        try (InputStream in = jar.getInputStream(entry)) {
            ClassReader reader = new ClassReader(in);
            ClassNode node = new ClassNode();
            // SKIP_FRAMES: we only read instructions, so stack frames are not needed (faster)
            reader.accept(node, ClassReader.SKIP_FRAMES);
            return node;
        } catch (Exception e) {
            System.err.println("  could not read " + entry.getName() + ": " + e.getMessage());
            return null;
        }
    }

    private static void printSummary(String jarPath, int classCount, int methodCount, List<Call> calls) {
        System.out.println("JAR:      " + jarPath);
        System.out.println("Classes:  " + classCount);
        System.out.println("Methods:  " + methodCount);
        System.out.println("Calls:    " + calls.size());
        System.out.println();

        Map<String, List<Call>> byCategory = new TreeMap<>();
        for (Call c : calls) {
            String category = SensitiveApis.categoryOf(c.owner(), c.name());
            if (category != null) {
                byCategory.computeIfAbsent(category, k -> new ArrayList<>()).add(c);
            }
        }

        if (byCategory.isEmpty()) {
            System.out.println("No sensitive API calls found.");
            return;
        }

        System.out.println("Sensitive API calls by category:");
        for (var e : byCategory.entrySet()) {
            long inStaticInit = e.getValue().stream().filter(c -> c.inMethod().equals("<clinit>")).count();
            System.out.printf("  %-16s %5d   (in static initialisers: %d)%n", e.getKey(), e.getValue().size(), inStaticInit);
        }

        System.out.println();
        System.out.println("Examples (up to 3 per category):");
        for (var e : byCategory.entrySet()) {
            System.out.println("  [" + e.getKey() + "]");
            e.getValue().stream().limit(3).forEach(c ->
                    System.out.println("    " + c.where() + "  ->  " + c.target()));
        }
    }
}
