"""
Extracts top N passwords from a source dictionary file.
"""
import os
import sys

def extract_passwords(source_file='rockyou.txt', target_file='passwords.txt', count=10000):
    if not os.path.exists(source_file):
        print(f"Error: {source_file} not found!")
        sys.exit(1)

    passwords = []
    print(f"Extracting first {count} passwords from {source_file}...")
    
    with open(source_file, 'r', encoding='latin-1', errors='replace') as sf:
        for line in sf:
            pwd = line.rstrip('\r\n')
            if pwd:
                passwords.append(pwd)
            if len(passwords) >= count:
                break
                
    with open(target_file, 'w', encoding='utf-8') as tf:
        for p in passwords:
            tf.write(p + '\n')
            
    print(f"Successfully extracted {len(passwords)} passwords to {target_file}")
    return len(passwords)

if __name__ == '__main__':
    extract_passwords()
