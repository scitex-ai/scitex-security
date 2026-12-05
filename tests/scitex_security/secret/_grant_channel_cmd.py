"""A stand-in for the operator's mail, driven by the ``command`` channel.

    _grant_channel_cmd.py ask DIR EVENT_ID NOTICE_FILE   keep the question
    _grant_channel_cmd.py replies DIR                    print the answers
    _grant_channel_cmd.py broken DIR ...                 exit 3 (mail is down)

Questions land in ``DIR/asked/<event id>.json``; the test plays the
operator by appending JSON lines to ``DIR/replies.jsonl``.
"""

import shutil
import sys
from pathlib import Path


def main(argv) -> int:
    mode, directory = argv[0], Path(argv[1])
    if mode == "ask":
        (directory / "asked").mkdir(exist_ok=True)
        shutil.copyfile(argv[3], directory / "asked" / f"{argv[2]}.json")
        return 0
    if mode == "replies":
        replies = directory / "replies.jsonl"
        if replies.is_file():
            sys.stdout.write(replies.read_text(encoding="utf-8"))
        return 0
    sys.stderr.write("dummy mail is down\n")
    return 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
