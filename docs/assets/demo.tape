# Reproducible Charmbracelet VHS script for FerroSeal 15-second CLI demo
# Run with: vhs docs/assets/demo.tape

Output docs/assets/demo.gif
Set Shell "bash"
Set FontSize 15
Set Width 920
Set Height 520
Set Padding 20
Set Theme "TokyoNight"
Set Framerate 24
Set TypingSpeed 40ms

Type "# 1. Generate Hybrid Post-Quantum (X25519 + ML-KEM-768) keypair"
Enter
Type "ferroseal keygen --pq --output alice.key --pub-out alice.pub"
Enter
Sleep 1.2s

Type "# 2. Stream-encrypt with Zstd + ML-KEM-768 + 3-of-5 Shamir quorum"
Enter
Type "ferroseal encrypt backup.tar -z zstd --recipient-file alice.pub --create-quorum 3:5 -o backup.tar.epkg"
Enter
Sleep 1.5s

Type "# 3. Inspect container header without decrypting"
Enter
Type "ferroseal inspect backup.tar.epkg"
Enter
Sleep 1.5s

Type "# 4. Zero-disk-write integrity verification (Header-MAC + all chunk AEAD tags)"
Enter
Type "ferroseal verify backup.tar.epkg -i alice.key"
Enter
Sleep 1.5s

Type "# 5. Authenticate and decrypt"
Enter
Type "ferroseal decrypt backup.tar.epkg -i alice.key -o restored.tar"
Enter
Sleep 3s
