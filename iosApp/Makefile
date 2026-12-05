.PHONY: build archive ipa install test

SCHEME ?= PrivacyMesh
PROJECT ?= PrivacyMesh.xcodeproj
CONFIG ?= Debug

build:
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration $(CONFIG) -sdk iphonesimulator build

test:
	swift test --package-path . 2>/dev/null || xcodebuild -project $(PROJECT) -scheme PrivacyMeshCore -sdk iphonesimulator test

archive:
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Release archive -archivePath build/PrivacyMesh.xcarchive

ipa:
	xcodebuild -exportArchive -archivePath build/PrivacyMesh.xcarchive -exportPath build/ -exportOptionsPlist ExportOptions.plist

install: build
	xcrun simctl install booted build/Debug-iphonesimulator/PrivacyMesh.app
