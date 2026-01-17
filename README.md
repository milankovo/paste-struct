# Paste Struct

A convenient IDA Pro plugin that applies the last used struct type to operands in your disassembly view.

## Features

- **Quick struct application**: Uses keyboard shortcut (Shift+T) to apply the most recently used struct type to the current operand
- **Automatic tracking**: Remembers the last struct type whenever you apply one to an operand
- **Seamless integration**: Works directly in the disassembly view

## Usage

1. Apply a struct type to an operand in the normal way (through the "Struct member" dialog)
2. Navigate to another operand where you want to use the same struct type
3. Press **Shift+T** to instantly apply the last used struct type

This is especially useful when working with multiple similar structures or when analyzing code with repetitive struct usage patterns.

## Requirements

- IDA Pro 9.0 or later

## License

MIT
