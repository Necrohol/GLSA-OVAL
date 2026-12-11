# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2

EAPI=8

PYTHON_COMPAT=( python3_{11..14} )
DISTUTILS_USE_PEP517=hatchling

inherit distutils-r1

DESCRIPTION="Gentoo GLSA to SCAP OVAL feed generator"
HOMEPAGE="https://github.com/Necrohol/GLSA-OVAL"

if [[ ${PV} == *9999* ]]; then
	inherit git-r3
	EGIT_REPO_URI="https://github.com/Necrohol/GLSA-OVAL.git"
else
	SRC_URI="https://github.com/Necrohol/GLSA-OVAL/archive/refs/tags/v${PV}.tar.gz -> ${P}.tar.gz"
	KEYWORDS="~amd64 ~arm64"
	S="${WORKDIR}/GLSA-OVAL-${PV}"
fi

LICENSE="GPL-3"
SLOT="0"

RDEPEND="
	dev-python/fire[${PYTHON_USEDEP}]
	dev-python/gitpython[${PYTHON_USEDEP}]
	dev-python/lxml[${PYTHON_USEDEP}]
	dev-python/nvdlib[${PYTHON_USEDEP}]
	dev-python/pyforgejo[${PYTHON_USEDEP}]
	dev-python/requests[${PYTHON_USEDEP}]
	dev-python/rich[${PYTHON_USEDEP}]
"
BDEPEND="dev-python/hatchling[${PYTHON_USEDEP}]"
