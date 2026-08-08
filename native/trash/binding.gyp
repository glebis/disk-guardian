{
  "targets": [
    {
      "target_name": "trash",
      "sources": [ "src/trash.mm" ],
      "conditions": [
        [ "OS==\"mac\"", {
          "link_settings": {
            "libraries": [ "$(SDKROOT)/System/Library/Frameworks/Foundation.framework" ]
          },
          "xcode_settings": {
            "CLANG_ENABLE_OBJC_ARC": "YES",
            "GCC_ENABLE_CPP_EXCEPTIONS": "NO",
            "MACOSX_DEPLOYMENT_TARGET": "11.0",
            "OTHER_CFLAGS": [ "-fobjc-arc" ]
          }
        } ]
      ]
    }
  ]
}
