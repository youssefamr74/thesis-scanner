package dev.youssef.scanner;

import java.util.Arrays;

/**
 * Entry point with two commands:
 *
 *   java -jar scanner.jar scan <file.jar> [--all]     look inside one JAR (human-readable)
 *   java -jar scanner.jar extract <folder> [...]      write features.csv for all JARs (for the model)
 */
public class Main {
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            printUsage();
            System.exit(1);
        }
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        switch (args[0]) {
            case "scan" -> CallLister.main(rest);
            case "extract" -> FeatureExtractor.main(rest);
            default -> {
                // Old style still works: java -jar scanner.jar some.jar
                if (args[0].toLowerCase().endsWith(".jar")) CallLister.main(args);
                else { printUsage(); System.exit(1); }
            }
        }
    }

    private static void printUsage() {
        System.err.println("Usage:");
        System.err.println("  java -jar scanner.jar scan <file.jar> [--all]");
        System.err.println("  java -jar scanner.jar extract <folder> [more folders] [--manifest data/manifest.csv] [--out data/features.csv]");
    }
}
