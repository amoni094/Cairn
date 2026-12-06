.PHONY: build archive ipa install test

SCHEME ?= Cairn
PROJECT ?= Cairn.xcodeproj
CONFIG ?= Debug

build:
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration $(CONFIG) -sdk iphonesimulator build

test:
	swift test --package-path . 2>/dev/null || xcodebuild -project $(PROJECT) -scheme CairnCore -sdk iphonesimulator test

archive:
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Release archive -archivePath build/Cairn.xcarchive

ipa:
	xcodebuild -exportArchive -archivePath build/Cairn.xcarchive -exportPath build/ -exportOptionsPlist ExportOptions.plist

install: build
	xcrun simctl install booted build/Debug-iphonesimulator/Cairn.app
