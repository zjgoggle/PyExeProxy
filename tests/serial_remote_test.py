import serial_xfer, windows_serial as serial; ser = serial.Serial('COM9'); serial_xfer.interactive_shell(ser)
serial_xfer.push_file(ser, source_stream, '~/tmp/README.md')
serial_xfer.pull_file(ser, '~/tmp/README.md', destination_stream)