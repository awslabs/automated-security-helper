"""The two remedy texts a scanner plugin shares with the config layer.

A scanner plugin ends the description of an operator-only option with
:data:`SET_BY_THE_OPERATOR`, and the warning for an option it refuses with
:data:`KEEP_A_SETTING`. The config layer builds its confinement warnings from the
same two texts: ``config/confinement_remedy.py`` holds the remedies built on them and
re-exports both under the names its importers have always used. They are declared
here, in the plugin contract, because a plugin may import the contract but not the
config layer. Kept free of imports, so either side can use them without an import
cycle.
"""

#: The remedy every confinement warning gives.
KEEP_A_SETTING = (
    "To keep a setting, move the file outside every git checkout, or pass the "
    "setting with --config-overrides. A file inside the scanned directory has to "
    "move out of it as well."
)

#: Who sets an option that only the operator chooses, as the option's description
#: gives it.
SET_BY_THE_OPERATOR = (
    "Used only when the operator sets it, with --config-overrides or in a config "
    "file outside every git checkout and the scanned directory: a config file "
    "inside one, or one an MCP client delivered, does not choose it."
)
