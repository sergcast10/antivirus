import os
import re

file_path = "c:/Users/sacd/Desktop/nodejs practica/antivirus/mobile-flutter/lib/main.dart"
with open(file_path, "r", encoding="utf-8") as f:
    content = f.read()

# 1. Add missing imports at the top
if "dart:typed_data" not in content:
    content = content.replace("import 'dart:convert';", "import 'dart:convert';\nimport 'dart:typed_data';\nimport 'dart:async';\nimport 'package:otp/otp.dart';")

# 2. Remove the misplaced imports in the middle
content = content.replace("import 'package:otp/otp.dart';\nimport 'dart:async';\n", "")

# 3. Fix decrypt64 -> encrypter.decryptBytes
def replace_decrypt(match):
    return f"final encrypter = encrypt.Encrypter(fernet);\n            final decrypted = encrypter.decryptBytes(encrypt.Encrypted.fromBase64({match.group(1)}));"

content = re.sub(r'final decrypted = fernet\.decrypt64\((.*?)\);', replace_decrypt, content)

# 4. Fix fernet.encrypt -> encrypter.encrypt
def replace_encrypt(match):
    return f"final encrypter = encrypt.Encrypter(fernet);\n      final encryptedContent = encrypter.encrypt({match.group(1)}).bytes;"

content = re.sub(r'final encryptedContent = fernet\.encrypt\((.*?)\)\.bytes;', replace_encrypt, content)

# 5. Fix addRoundRect -> addRRect
content = content.replace("addRoundRect", "addRRect")

# 6. Fix torchState for mobile_scanner
content = re.sub(r"IconButton\(\s*icon: ValueListenableBuilder\([\s\S]*?onPressed: \(\) => _scannerController\.toggleTorch\(\),\s*\),", 
                 r"IconButton(\n                  icon: const Icon(Icons.flash_on, color: Colors.white),\n                  onPressed: () => _scannerController.toggleTorch(),\n                ),", content)


# 7. Move _buildLockedUI and _buildAuthenticatorUI back to _AuthenticatorScreenState.
match_methods = re.search(r'(  Widget _buildLockedUI\(\) \{[\s\S]*?\}\n\n  Widget _buildAuthenticatorUI\(\) \{[\s\S]*?\n\})', content)
if match_methods:
    methods_str = match_methods.group(1)
    content = content.replace(methods_str, "")
    
    insert_marker = "    } finally {\n      if (mounted) setState(() { _isLoading = false; });\n    }\n  }"
    idx = content.find(insert_marker)
    if idx != -1:
        insertion_point = idx + len(insert_marker)
        content = content[:insertion_point] + "\n\n" + methods_str + content[insertion_point:]

with open(file_path, "w", encoding="utf-8") as f:
    f.write(content)

print("Fixes applied successfully.")
