# thesis-scanner

MSc thesis project: machine-learning detection of malicious code in Java/Spring libraries.

## Folders

```
analyzer/   Java (Maven): reads JAR files with ASM, writes features
scripts/    Python: downloads JARs, library lists, feature check
data/       manifest.csv (record of every JAR), features.csv, and the JARs (not in Git)
```

## 1. Download the benign JARs

Needs Python 3.10 or newer. No extra packages.

```bash
python scripts/download_jars.py scripts/benign_b1.txt --set B1
python scripts/download_jars.py scripts/benign_b2_hard_negatives.txt --set B2
```

- JARs go to `data/jars/B1/` and `data/jars/B2/`.
- Every JAR gets a row in `data/manifest.csv`: SHA-256 hash, set, label, version, source URL.
- Safe to run again: anything already downloaded is skipped.

## 2. Build the analyser

Java 17 or newer. In IntelliJ: Maven panel, `scanner > Lifecycle > clean`, then `package`.
Or in a terminal: `cd analyzer` then `mvn clean package`.

This creates `analyzer/target/scanner.jar`.

## 3. Look inside one JAR (for you, human-readable)

```bash
java -jar analyzer/target/scanner.jar scan data/jars/B1/<file>.jar
java -jar analyzer/target/scanner.jar scan data/jars/B1/<file>.jar --all
```

## 4. Extract features for every JAR (for the model)

```bash
java -jar analyzer/target/scanner.jar extract data/jars
```

Writes `data/features.csv`: one row per JAR, 6 ID columns and 82 feature columns.
Labels come from `data/manifest.csv`, matched by SHA-256. Options:
`--manifest <file>` and `--out <file>`.

Then check it:

```bash
pip install pandas
python scripts/check_features.py
```

## 5. Malware samples, set M3 (INSIDE THE VM ONLY)

Run the whole pipeline inside the Ubuntu VM, and copy only `features.csv` and `manifest.csv`
out (through Git). Those two files are plain numbers and text and contain no malware.

```bash
# inside the VM, in the project folder
sudo apt install -y openjdk-17-jdk maven python3-pip git
pip install pyzipper pandas
export MB_AUTH_KEY=your-key

python3 scripts/download_jars.py scripts/benign_b1.txt --set B1
python3 scripts/download_jars.py scripts/benign_b2_hard_negatives.txt --set B2
python3 scripts/fetch_malwarebazaar.py --limit 50 --extract      # small test first
python3 scripts/fetch_malwarebazaar.py --limit 1000 --extract    # full run

cd analyzer && mvn clean package && cd ..
java -jar analyzer/target/scanner.jar extract data/jars data/malware/M3/jars
python3 scripts/check_features.py
```

- Samples arrive as AES-encrypted ZIPs (password `infected`) in `data/malware/M3/zips/`.
- `--extract` unpacks each to `data/malware/M3/jars/<sha256>.jar` and checks the hash. The
  extractor only reads these files. Never run them.
- In the manifest, `artifact_id` holds the malware family (STRRAT, jRAT and so on). Use it to
  group samples in cross-validation, the same way libraries are grouped.
- `data/malware/`, `data/jars/` and all `.zip` files are in `.gitignore`. Check `git status`
  before every push from the VM.

## The features (82)

| Group | Columns | Meaning |
| --- | --- | --- |
| Structure | `n_classes`, `n_methods`, `n_calls`, `mean_method_size`, `share_short_class_names`, `share_short_method_names`, `share_classes_with_clinit` | Size and obfuscation signals |
| Sensitive APIs and context | `api_<category>`, `api_<category>_in_clinit`, `_in_constructor`, `_in_autorun` for 12 categories | How often each risky API is called, and whether it sits in code that runs by itself |
| Combinations | `combo_environment_network`, `combo_file_read_network`, `combo_network_process`, `combo_network_classloading`, `combo_decoding_classloading`, `combo_decoding_process`, `combo_decoding_reflection`, `n_categories_in_clinit` | Two risky behaviours in the same method |
| Strings | `n_strings`, `string_entropy_mean`, `string_entropy_max`, `n_high_entropy_strings`, `n_base64_like_strings`, `n_ip_strings`, `n_url_strings`, `n_suspicious_host_strings`, `n_sensitive_path_strings`, `n_shell_strings` | Hidden data, addresses, secret file paths |
| Non-class content | `n_nested_jars`, `n_native_libs`, `n_executables`, `n_scripts`, `n_service_files`, `n_autorun_classes`, `has_spring_autoconfig`, `has_main_class`, `has_java_agent` | Bundled binaries and auto-start entries |

Categories: process, network, reflection, classloading, decoding, crypto, environment, native,
scripting, deserialization, file-write, file-read (see `SensitiveApis.java`).

"Autorun" means code that runs without anyone calling it: static initialisers, `@PostConstruct`
methods, classes listed in `META-INF/spring.factories`, Spring `.imports` files,
`META-INF/services`, and Java agents.

## Known limits (write these in the thesis)

- Raw size features (`n_classes`, `n_methods`, `n_calls`, `n_strings`) can leak the label if
  malicious JARs are much smaller. Train with and without them and compare.
- Calls through reflection or other indirect calls are only seen as reflection, not as the real target.
- `n_ip_strings` also matches some version numbers like `1.2.3.4`.

## Safety

Malware samples (MalwareBazaar, real Maven cases) never go in this folder on your normal system.
Keep them zipped, inside the virtual machine, and never run them.
