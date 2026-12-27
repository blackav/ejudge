"""Regression tests for the runjava wrappers, using only local synthetic JARs."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


class JarLauncherTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(['make', '-s', '-f', 'Makefile.in', 'all'],
                       cwd=ROOT / 'scripts', check=True)

    def check_launcher(self, headers, launcher):
        for legacy in (True, False):
            name = 'runjava' if legacy else 'runjava2'
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                wd = Path(td)
                jar = wd / 'test solution.jar'
                with ZipFile(jar, 'w', ZIP_DEFLATED) as z:
                    z.writestr('META-INF/MANIFEST.MF',
                               'Manifest-Version: 1.0\r\n' + headers + '\r\n')
                for cmd in ('java', 'scala'):
                    stub = wd / cmd
                    stub.write_text('#!/bin/sh\nprintf "%s\\n" "${0##*/}" "$@"\n')
                    stub.chmod(0o755)
                javaconfig = wd / 'javac.cfg'
                javaconfig.write_text('JAVARUN=java\n')
                env = dict(os.environ, PATH=str(wd) + os.pathsep + os.environ['PATH'],
                           JAVARUN='java', EJUDGE_LANG_CONFIG=str(javaconfig),
                           EJUDGE_JAVA_FLAGS='-Xmx128m', EJUDGE_FLAGS='',
                           EJUDGE_FLAGS_2='', EJUDGE_JAVA_COMPILER='')
                template = (ROOT / 'scripts' / (name + '.in')).read_text()
                # Ejudge embeds the selected compiler configurations in runjava2.
                script = wd / name
                script.write_text(template.replace('#include javac.cfg', 'JAVARUN=java')
                                  .replace('#include javac7.cfg', 'JAVARUN=java'))
                result = subprocess.run(
                    ['bash', str(script),
                     str(jar), 'argument with spaces'],
                    cwd=wd, env=env, capture_output=True, text=True, check=True)
                args = ['scala', '-J-Xmx128m'] if launcher == 'scala' else ['java', '-Xmx128m', '-jar']
                self.assertEqual(result.stdout.splitlines(), [*args, str(jar), 'argument with spaces'])

    def test_language_classifier(self):
        classifier = ROOT / 'scripts' / 'jar-language.sh'
        for manifest, expected in [
            (None, 'java'),
            ('Main-Class: demo.KotlinScala', 'java'),
            ('Created-By: JetBrains Kotlin', 'kotlin'),
            ('Scala-Compiler-Version: 2.11.12', 'scala'),
            ('Created-By: JetBrains Kotlin\r\n\r\nName: scala.class\r\n'
             'Scala-Compiler-Version: 2.13', 'kotlin'),
        ]:
            with self.subTest(manifest=manifest), tempfile.TemporaryDirectory() as td:
                jar = Path(td) / 'example.jar'
                with ZipFile(jar, 'w', ZIP_DEFLATED) as z:
                    z.writestr('resource.txt', 'example')
                    if manifest is not None:
                        z.writestr('META-INF/MANIFEST.MF',
                                   'Manifest-Version: 1.0\r\n' + manifest + '\r\n\r\n')
                result = subprocess.run(
                    ['bash', '-c', '. "$1"; classify_jar "$2"; printf %s "$jar_language"',
                     '_', str(classifier), str(jar)],
                    capture_output=True, text=True, check=True)
                self.assertEqual(result.stdout, expected)

    def test_java_main_class_is_not_compiler_metadata(self):
        self.check_launcher('Main-Class: demo.ScalaExample\r\n', 'java')

    def test_scalac_version(self):
        self.check_launcher('Scala-Compiler-Version: 2.13.16\r\nMain-Class: Main\r\n', 'scala')

    def test_ejudge_sbt_manifest(self):
        self.check_launcher('Implementation-language: Scala\r\nMain-Class: Main\r\n', 'scala')

    def test_kotlin_uses_java(self):
        self.check_launcher('Created-By: JetBrains Kotlin\r\nMain-Class: ScalaKt\r\n', 'java')

    def test_entry_section_is_not_main_manifest(self):
        self.check_launcher('Main-Class: Main\r\n\r\nName: example\r\nImplementation-language: Scala\r\n', 'java')

    def test_folded_case_insensitive_attribute(self):
        self.check_launcher('implementation-language: Sc\r\n ala\r\n', 'scala')


if __name__ == '__main__':
    unittest.main()
