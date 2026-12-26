# Inspect only the main manifest attributes. Java is also the fallback for
# unrecognized compiler metadata or a JAR whose manifest cannot be read.
classify_jar()
{
    jar_language=$(
        set -o pipefail
        unzip -p "$1" META-INF/MANIFEST.MF | LC_ALL=C awk '
            function attribute(    s) {
                s = tolower(header)
                if (s ~ /^scala-compiler-version: .+/ || s == "implementation-language: scala")
                    language = "scala"
                else if (s == "created-by: jetbrains kotlin" && language != "scala")
                    language = "kotlin"
            }
            BEGIN { language = "java" }
            !done {
                sub(/\r$/, "")
                if (/^ /) { header = header substr($0, 2); next }
                attribute()
                header = $0
                if (!length(header)) done = 1
            }
            END { attribute(); print language }'
    ) || jar_language=java
}
