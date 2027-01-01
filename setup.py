# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
import os
import re
from setuptools import setup, find_packages, Command


class CleanCommand(Command):
    user_options = []

    def initialize_options(self):
        pass

    def finalize_options(self):
        pass

    def run(self):
        os.system('python -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in (\'build\', \'dist\')]"')


def get_init_content():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'evillimiter', '__init__.py'), 'r') as f:
        return f.read()


def get_version():
    version_match = re.search(r'^__version__ = [\'"](\d\.\d\.\d)[\'"]', get_init_content(), re.M)
    if version_match:
        return version_match.group(1)

    raise RuntimeError('Unable to locate version string.')


def get_description():
    desc_match = re.search(r'^__description__ = [\'"]((.)*)[\'"]', get_init_content(), re.M)
    if desc_match:
        return desc_match.group(1)

    raise RuntimeError('Unable to locate description string.')


NAME = 'evillimiter'
AUTHOR = 'bitbrute'
AUTHOR_EMAIL = 'bitbrute@gmail.com'
LICENSE = 'MIT'
VERSION = get_version()
URL = 'https://github.com/bitbrute/evillimiter'
DESCRIPTION = get_description()
KEYWORDS = ["evillimiter", "limit", "bandwidth", "network"]
PACKAGES = find_packages()
INCLUDE_PACKAGE_DATA = True

CLASSIFIERS = ['Development Status :: 3 - Alpha',
               'Environment :: Console',
               'Intended Audience :: End Users/Desktop',
               'Intended Audience :: System Administrators',
               'Intended Audience :: Developers',
               'License :: OSI Approved :: MIT License',
               'Natural Language :: English',
               'Operating System :: Unix',
               'Operating System :: Microsoft :: Windows',
               'Programming Language :: Python :: 3',
               'Programming Language :: Python :: 3 :: Only',
               'Topic :: System :: Networking',
               ]

PYTHON_REQUIRES = '>= 3'
ENTRY_POINTS = {'console_scripts': ['evillimiter = evillimiter.evillimiter:run']}

INSTALL_REQUIRES = ['colorama',
                    'netaddr',
                    'tqdm',
                    'scapy',
                    'terminaltables',
                    'pywebview>=6.1,<7; platform_system == "Windows"',
                    'netifaces; platform_system != "Windows"',
                    ]

CMDCLASS = {'clean': CleanCommand}


setup(
    name=NAME,
    author=AUTHOR,
    author_email=AUTHOR_EMAIL,
    description=DESCRIPTION,
    license=LICENSE,
    keywords=KEYWORDS,
    packages=PACKAGES,
    include_package_data=INCLUDE_PACKAGE_DATA,
    package_data={'evillimiter': ['web/*.html', 'web/*.css', 'web/*.js', 'web/*.ico']},
    version=VERSION,
    python_requires=PYTHON_REQUIRES,
    entry_points=ENTRY_POINTS,
    install_requires=INSTALL_REQUIRES,
    classifiers=CLASSIFIERS,
    url=URL,
    cmdclass=CMDCLASS,
)
