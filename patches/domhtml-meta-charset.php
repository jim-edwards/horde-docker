<?php
/*
 * Horde\Util\Domhtml (horde/util 3) takes the document encoding from libxml,
 * which copies <meta charset="..."> verbatim. Some mailers write
 * <meta charset="text/html; charset=iso-8859-1">, so the encoding becomes that
 * whole string and the next charset conversion throws "Unable to convert
 * character set from "utf-8" to "text/html; charset=iso-8859-1"", which kills
 * IMP's message view. libxml can't decode with such a name either, so report
 * the charset it really used: UTF-8 when Domhtml prefixed the XML declaration,
 * otherwise libxml's iso-8859-1 default.
 *
 * Usage: php domhtml-meta-charset.php <path to vendor/horde/util/src/Domhtml.php>
 * Prints what it did; leaves the file alone if the code changed upstream.
 */
$file = $argv[1] ?? '';
$src = @file_get_contents($file);
if ($src === false) {
    fwrite(STDERR, "Domhtml meta charset patch: cannot read $file\n");
    exit(1);
}
if (strpos($src, 'libxml copies <meta charset') !== false) {
    echo "Domhtml meta charset patch: already applied\n";
    exit(0);
}

$anchor = <<<'PHP'
            $this->dom->loadHTML($html);
        }
    }
PHP;
$fix = <<<'PHP'
            $this->dom->loadHTML($html);
        }

        /* libxml copies <meta charset="..."> verbatim, so a bogus value such
         * as "text/html; charset=iso-8859-1" became the document encoding and
         * every later charset conversion failed. libxml couldn't decode with
         * it either, so report the charset it really used. */
        if ($this->dom->encoding
            && !preg_match('/^[A-Za-z0-9._:+-]+$/', $this->dom->encoding)) {
            $this->dom->encoding = (strpos($html, '<?xml encoding="UTF-8"?>') === 0)
                ? 'UTF-8'
                : 'iso-8859-1';
        }
    }
PHP;

if (substr_count($src, $anchor) !== 1) {
    echo "Domhtml::_loadHTML changed upstream, meta charset patch not applied\n";
    exit(0);
}
file_put_contents($file, str_replace($anchor, $fix, $src));
echo "Domhtml meta charset patch: applied\n";
