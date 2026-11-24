package dev.youssef.scanner;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Runs JarFeatures over every JAR in one or more folders and writes one CSV row per JAR.
 * Labels (set, label, library) come from data/manifest.csv, matched by SHA-256 hash.
 *
 * Usage:
 *   java -jar scanner.jar extract data/jars [more folders...] [--manifest data/manifest.csv] [--out data/features.csv]
 */
final class FeatureExtractor {

    /** Columns that describe the row. They are NOT features and must never go into the model. */
    private static final List<String> ID_COLUMNS = List.of("sha256", "file", "set", "label", "group_id", "artifact_id");

    private FeatureExtractor() {}

    static void main(String[] args) throws IOException {
        List<Path> inputs = new ArrayList<>();
        Path manifestPath = Path.of("data/manifest.csv");
        Path outPath = Path.of("data/features.csv");

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--manifest" -> manifestPath = Path.of(args[++i]);
                case "--out" -> outPath = Path.of(args[++i]);
                default -> inputs.add(Path.of(args[i]));
            }
        }
        if (inputs.isEmpty()) {
            System.err.println("Usage: java -jar scanner.jar extract <folder> [more folders] [--manifest file] [--out file]");
            System.exit(1);
        }

        List<Path> jars = findJars(inputs);
        Map<String, Map<String, String>> manifest = readManifest(manifestPath);
        System.out.println("Found " + jars.size() + " JARs. Manifest rows: " + manifest.size());

        if (outPath.getParent() != null) Files.createDirectories(outPath.getParent());
        int ok = 0, failed = 0, unlabelled = 0;
        long start = System.currentTimeMillis();

        try (BufferedWriter out = Files.newBufferedWriter(outPath, StandardCharsets.UTF_8)) {
            List<String> featureNames = null;

            for (int i = 0; i < jars.size(); i++) {
                Path jar = jars.get(i);
                String tag = "[" + (i + 1) + "/" + jars.size() + "] " + jar.getFileName();
                Map<String, Number> features;
                String sha;
                try {
                    sha = sha256(jar);
                    features = JarFeatures.extract(jar.toString());
                } catch (Exception e) {
                    System.out.println(tag + "  FAILED: " + e.getMessage());
                    failed++;
                    continue;
                }

                if (featureNames == null) {
                    featureNames = new ArrayList<>(features.keySet());
                    List<String> header = new ArrayList<>(ID_COLUMNS);
                    header.addAll(featureNames);
                    out.write(String.join(",", header));
                    out.newLine();
                }

                Map<String, String> meta = manifest.getOrDefault(sha, Map.of());
                if (meta.isEmpty()) unlabelled++;
                List<String> row = new ArrayList<>();
                row.add(sha);
                row.add(csv(jar.toString().replace('\\', '/')));
                row.add(csv(meta.getOrDefault("set", "")));
                row.add(csv(meta.getOrDefault("label", "unknown")));
                row.add(csv(meta.getOrDefault("group_id", "")));
                row.add(csv(meta.getOrDefault("artifact_id", "")));
                for (String name : featureNames) row.add(format(features.get(name)));
                out.write(String.join(",", row));
                out.newLine();

                ok++;
                System.out.println(tag + "  ok");
            }
        }

        double seconds = (System.currentTimeMillis() - start) / 1000.0;
        System.out.println();
        System.out.printf(Locale.ROOT, "Done in %.1fs. Rows written: %d, failed: %d, not in manifest: %d%n", seconds, ok, failed, unlabelled);
        System.out.println("Output: " + outPath);
    }

    private static List<Path> findJars(List<Path> inputs) throws IOException {
        List<Path> jars = new ArrayList<>();
        for (Path p : inputs) {
            if (Files.isRegularFile(p)) {
                jars.add(p);
            } else if (Files.isDirectory(p)) {
                try (Stream<Path> walk = Files.walk(p)) {
                    walk.filter(Files::isRegularFile)
                        .filter(x -> x.toString().toLowerCase(Locale.ROOT).endsWith(".jar"))
                        .sorted()
                        .forEach(jars::add);
                }
            } else {
                System.err.println("Not found, skipping: " + p);
            }
        }
        return jars;
    }

    /** Reads manifest.csv into sha256 -> {column -> value}. */
    private static Map<String, Map<String, String>> readManifest(Path path) throws IOException {
        Map<String, Map<String, String>> bySha = new HashMap<>();
        if (!Files.exists(path)) {
            System.out.println("No manifest at " + path + ": every row will be labelled 'unknown'.");
            return bySha;
        }
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        if (lines.isEmpty()) return bySha;
        List<String> header = parseCsvLine(lines.get(0));
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) continue;
            List<String> values = parseCsvLine(line);
            Map<String, String> row = new HashMap<>();
            for (int i = 0; i < header.size() && i < values.size(); i++) row.put(header.get(i), values.get(i));
            String sha = row.get("sha256");
            if (sha != null) bySha.put(sha, row);
        }
        return bySha;
    }

    /** Minimal CSV parser: handles quoted values with commas and doubled quotes. */
    private static List<String> parseCsvLine(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quoted) {
                if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cur.append('"'); i++; }
                else if (c == '"') quoted = false;
                else cur.append(c);
            } else if (c == '"') quoted = true;
            else if (c == ',') { out.add(cur.toString()); cur.setLength(0); }
            else cur.append(c);
        }
        out.add(cur.toString());
        return out;
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[1 << 16];
            int read;
            while ((read = in.read(buf)) > 0) md.update(buf, 0, read);
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String format(Number n) {
        if (n instanceof Double d) return String.format(Locale.ROOT, "%.4f", d);
        return String.valueOf(n);
    }

    private static String csv(String v) {
        if (v.contains(",") || v.contains("\"") || v.contains("\n")) return "\"" + v.replace("\"", "\"\"") + "\"";
        return v;
    }
}
