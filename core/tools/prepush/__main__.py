"""Run the pre-push check as a folder: python3 -I tools/prepush ARGS
(the hook, by hand, --pushed, --bind, --tree). The check is a folder of
modules; run this way, the folder is the import path."""
import sys

try:
    from . import main
except ImportError:
    from __init__ import main   # noqa: F401

if sys.argv[1:2] == ["--tree"]:
    try:
        from . import tree_scan
    except ImportError:
        import tree_scan
    sys.exit(tree_scan.main(sys.argv[2:]))
sys.exit(main())
