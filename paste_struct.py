"""
Apply the last used struct type to operands in the disassembly view.

Author: Milankovo, 2021-2026
License: MIT
"""

import idaapi
import idc

last_tid = None

class lrucache(object):
    def __init__(self, size):
        self.table = {}
        self.size = size

    def bump(self):
        for k in self.table:
            self.table[k] += 1        

    def add(self, item):
        seen = item in self.table
        if seen and self.table[item] == 0:
            return

        self.bump()
        #make place for new item
        if not seen and len(self.table) == self.size:
            for k in self.table:
                if self.table[k] ==  self.size:
                    del self.table[k]
                    break
        
        self.table[item] = 0

    def rating(self, item):
        if item in self.table:
            return self.table[item]
        return self.size
        
LRU = lrucache(10)

class operand_changed_t(idaapi.IDB_Hooks):
    def op_type_changed(self, ea, n):
        flags = idaapi.get_flags(ea)

        global last_tid
        buf = idaapi.opinfo_t()
        opi = idaapi.get_opinfo(buf, ea, n, flags)
        if not opi:
            return
        if not idaapi.is_stroff(flags, n):
            return
        last_tid = opi.path.ids[0]
        # parts = []
        # for i in range(opi.path.len):
        #    tid = opi.path.ids[i]
        #    parts.append("0x%08X (name=%s)" % (tid, idaapi.get_struc_name(tid)))


class apply_last_struct_handler_t(idaapi.action_handler_t):
    def __init__(self):
        idaapi.action_handler_t.__init__(self)

    def activate(self, ctx):
        global last_tid
        opnum = idaapi.get_opnum()
        idc.op_stroff(ctx.cur_ea, opnum, last_tid, 0)
        return 1

    def update(self, ctx):
        if ctx.widget_type != idaapi.BWN_DISASM:
            return idaapi.AST_DISABLE_FOR_WIDGET
        global last_tid

        if not last_tid:
            return idaapi.AST_DISABLE

        if not idaapi.is_code(idaapi.get_flags(ctx.cur_ea)):
            # print(f"not code {ctx.cur_flags=:x} {idaapi.code_flag()=:x} {idaapi.get_flags(ctx.cur_ea)=:x}")
            return idaapi.AST_DISABLE
        return idaapi.AST_ENABLE


class apply_last_struct(idaapi.plugin_t):
    flags = idaapi.PLUGIN_FIX | idaapi.PLUGIN_HIDE
    comment = "TODO"
    help = "TODO"
    wanted_name = "hx_last_struct"
    actname = "hx:apply_last_struct"
    wanted_hotkey = ""

    def init(self):
        addon = idaapi.addon_info_t()
        addon.id = "milankovo.paste_struct"
        addon.name = "Paste Struct"
        addon.producer = "Milankovo"
        addon.url = "https://github.com/milankovo/paste-struct"
        addon.version = "1.0.0"
        idaapi.register_addon(addon)
        idaapi.register_action(
            idaapi.action_desc_t(
                self.actname, "paste name", apply_last_struct_handler_t(), "Shift+T"
            )
        )
        self.hook = operand_changed_t()
        self.hook.hook()
        return idaapi.PLUGIN_KEEP

    def term(self):
        idaapi.unregister_action(self.actname)
        self.hook.unhook()

    def run(self, arg):
        pass


def PLUGIN_ENTRY():
    return apply_last_struct()
