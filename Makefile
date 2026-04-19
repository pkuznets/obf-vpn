# Ядро obfvpn (Linux / macOS) в native/; отладочный Swift CLI в client/swift/ObfVpnCore/
.PHONY: all clean swift-cli verify verify-local
all clean:
	$(MAKE) -C native $@

swift-cli:
	cd client/swift/ObfVpnCore && swift build -c release
	@echo "Swift CLI: client/swift/ObfVpnCore/.build/release/obfvpn-cli"

# Сборка + obfvpn-cli hello (сеть к server из profile). Без HELLO: VERIFY_SKIP_HELLO=1 make verify
verify:
	sh scripts/verify-change.sh

# Только сборки (без сети к серверу / старый NAK на проде)
verify-local:
	VERIFY_SKIP_HELLO=1 $(MAKE) verify
