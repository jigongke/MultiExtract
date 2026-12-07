"""兼容旧版脚本名的启动入口。"""

from multiextract import *
from multiextract import main


if __name__ == '__main__':
    raise SystemExit(main())
