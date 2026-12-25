<?php
/*
 * Lists the fully qualified \Horde\... classes that Horde's code instantiates or calls
 * statically but that the autoloader cannot load. Exits 1 if there are any.
 *
 * A Horde release can depend on a class that only exists in an unreleased version of
 * another package (horde/core 3.5.0 called Horde\Util\Collation, which no horde/util
 * release had, https://github.com/horde/Core/issues/275). Composer resolves it anyway,
 * the login page still renders, and Horde dies right after login. This finds that
 * without a logged-in session.
 *
 * Run inside the image: php ci/missing-classes.php (HORDE_DIR defaults to /var/www/horde).
 */

// Referenced on code paths that nothing in this image reaches; already so in the 2026-11 images.
$known = [
    'Horde\Log\Psr3Adapter', // horde/horde src/Factory/LoggerFactory.php
];

$dir = getenv('HORDE_DIR') ?: '/var/www/horde';
require $dir . '/vendor/autoload.php';

$missing = [];
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir . '/vendor/horde', FilesystemIterator::SKIP_DOTS));
foreach ($files as $file) {
    $path = $file->getPathname();
    if (substr($path, -4) !== '.php' || preg_match('#/(test|tests|doc|migration)/#', $path)) {
        continue;
    }
    $code = file_get_contents($path);
    preg_match_all('/(?:new\s+|[\s(!,=])\\\\(Horde\\\\[A-Za-z0-9_\\\\]+)(?:::|\()/', $code, $m);
    foreach (array_unique($m[1]) as $class) {
        if (in_array($class, $known, true)
            // optional classes the code checks for first, such as Horde\Bundle\PrecompiledRegistry
            || strpos($code, "class_exists('$class')") !== false
            || class_exists($class) || interface_exists($class) || trait_exists($class) || enum_exists($class)) {
            continue;
        }
        $missing[$class][] = substr($path, strlen($dir) + 1);
    }
}

foreach ($missing as $class => $where) {
    echo $class, ' (used in ', implode(', ', array_slice(array_unique($where), 0, 3)), ")\n";
}
exit($missing ? 1 : 0);
