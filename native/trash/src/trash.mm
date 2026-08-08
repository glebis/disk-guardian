// Moves exactly one filesystem item to the current user's Trash through
// -[NSFileManager trashItemAtURL:resultingItemURL:error:].
//
// This addon is deliberately dumb: one system call, one error mapping, nothing
// else. It performs no path resolution, no symlink handling, no recursion, and
// no deletion. Every policy decision — revalidation, owner and symlink checks,
// byte and count bounds — lives in the JavaScript protocol where it is testable
// (destructive-readiness spec §9.2).

#import <Foundation/Foundation.h>
#include <node_api.h>

#include <string>

namespace {

// Throws a JS Error whose `.code` is `code`, then returns nullptr so the caller
// can propagate the pending exception.
napi_value ThrowCoded(napi_env env, const char* code, const char* message) {
  napi_throw_error(env, code, message);
  return nullptr;
}

napi_value TrashItem(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) {
    return ThrowCoded(env, "invalid_path", "unable to read the call arguments");
  }
  if (argc < 1) {
    return ThrowCoded(env, "invalid_path", "trashItem requires an absolute path string");
  }

  napi_valuetype type;
  if (napi_typeof(env, argv[0], &type) != napi_ok || type != napi_string) {
    return ThrowCoded(env, "invalid_path", "trashItem requires an absolute path string");
  }

  size_t length = 0;
  if (napi_get_value_string_utf8(env, argv[0], nullptr, 0, &length) != napi_ok) {
    return ThrowCoded(env, "invalid_path", "unable to read the path argument");
  }
  std::string path(length, '\0');
  if (napi_get_value_string_utf8(env, argv[0], &path[0], length + 1, &length) != napi_ok) {
    return ThrowCoded(env, "invalid_path", "unable to read the path argument");
  }
  path.resize(length);

  if (path.empty() || path[0] != '/') {
    return ThrowCoded(env, "invalid_path", "path must be absolute");
  }
  if (path.find('\0') != std::string::npos) {
    return ThrowCoded(env, "invalid_path", "path must not contain a null byte");
  }

  napi_value result = nullptr;
  @autoreleasepool {
    NSFileManager* manager = [NSFileManager defaultManager];
    NSString* string = [manager stringWithFileSystemRepresentation:path.c_str() length:path.size()];
    if (string == nil) {
      return ThrowCoded(env, "invalid_path", "path is not a valid file system representation");
    }

    NSURL* url = [NSURL fileURLWithPath:string];
    if (url == nil) {
      return ThrowCoded(env, "invalid_path", "path could not be expressed as a file URL");
    }

    NSURL* resultingURL = nil;
    NSError* error = nil;
    if (![manager trashItemAtURL:url resultingItemURL:&resultingURL error:&error]) {
      NSString* description = error.localizedDescription;
      return ThrowCoded(env, "trash_failed",
                        description.length > 0 ? description.UTF8String
                                               : "NSFileManager could not move the item to Trash");
    }
    // Put-back reporting depends on the resulting URL, so its absence is a
    // failure rather than a success with an empty path (spec §9.2).
    if (resultingURL == nil) {
      return ThrowCoded(env, "trash_failed", "NSFileManager returned no resulting item URL");
    }

    const char* trashedPath = resultingURL.fileSystemRepresentation;
    if (trashedPath == nullptr) {
      return ThrowCoded(env, "trash_failed", "the resulting item URL has no file system representation");
    }

    napi_value trashedPathValue = nullptr;
    if (napi_create_object(env, &result) != napi_ok ||
        napi_create_string_utf8(env, trashedPath, NAPI_AUTO_LENGTH, &trashedPathValue) != napi_ok ||
        napi_set_named_property(env, result, "trashedPath", trashedPathValue) != napi_ok) {
      return ThrowCoded(env, "trash_failed", "unable to build the result object");
    }
  }
  return result;
}

napi_value Init(napi_env env, napi_value exports) {
  napi_value fn = nullptr;
  if (napi_create_function(env, "trashItem", NAPI_AUTO_LENGTH, TrashItem, nullptr, &fn) != napi_ok) {
    return nullptr;
  }
  if (napi_set_named_property(env, exports, "trashItem", fn) != napi_ok) {
    return nullptr;
  }
  return exports;
}

}  // namespace

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
