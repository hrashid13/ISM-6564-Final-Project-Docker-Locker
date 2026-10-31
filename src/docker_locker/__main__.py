"""python -m docker_locker scan <target> [--diff ...] [--eval]"""
import sys

from .pipeline import main

sys.exit(main())
