"""Launch the traceGRAND dashboard from its installed implementation."""

from tracegrand._version import __version__


if __name__ == "__main__":
    from tracegrand.tui import main

    main()
