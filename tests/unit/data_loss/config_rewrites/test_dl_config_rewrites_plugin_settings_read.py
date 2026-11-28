"""The plugin settings a rewrite report names are the ones a scan would read.

`ash config update`, `ash config lint --fix` and the config wizard rewrite a
config file from its parsed settings and then say what the rewrite removed. A scan
refuses a config file that uses a YAML alias, so the report names no plugin
setting that the old text reaches only through one: following the alias would name
a setting the scan never reads. The sections and comments the rewrite removed are
named either way, and the same plugin section written out in full is named.
"""

import pytest

from automated_security_helper.config.config_writer import rewrite_removals

pytestmark = pytest.mark.unit

#: What a rewrite writes here: the project name and no plugin section.
REWRITTEN = "project_name: demo\n"

#: The markdown reporter's section, written out where it is used.
WRITTEN_OUT = """\
project_name: demo
reporters:
  markdown:
    extension: md
"""

#: The same section, reached through an alias of a mapping written under another key.
THROUGH_AN_ALIAS = """\
project_name: demo
shared_section: &p
  extension: md
reporters:
  markdown: *p
"""


def test_a_plugin_section_reached_only_through_an_alias_names_no_setting(tmp_path):
    removed = rewrite_removals(tmp_path / ".ash.yaml", THROUGH_AN_ALIAS, REWRITTEN)

    assert removed.settings == (), removed.settings
    # The rest of the report stands: both sections the rewrite removed are named.
    assert [name for name, _ in removed.sections] == ["shared_section", "reporters"]


def test_the_same_section_written_out_is_named(tmp_path):
    removed = rewrite_removals(tmp_path / ".ash.yaml", WRITTEN_OUT, REWRITTEN)

    assert removed.settings == ("reporters.markdown.extension",), removed.settings
    assert [name for name, _ in removed.sections] == ["reporters"]
