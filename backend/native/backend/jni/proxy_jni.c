#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "include/vpn_jni.h"

extern int32_t startProxy(int32_t handle, struct go_string ifName,
                          struct go_string config, struct go_string uapiPath,
                          int32_t bypass, struct go_string dnsConfig,
                          struct go_string outerConfig, struct go_string rules,
                          struct go_string password, struct go_string geo_config);
extern int32_t replaceGeoRoutingProfile(int32_t handle, struct go_string profile);
extern int32_t prepareGeoRouting(int32_t handle, struct go_string environment, struct go_string password);
extern int32_t activateGeoRouting(int32_t handle);
extern void suspendGeoRouting(int32_t handle);
extern char *geoFakeIPStats(int32_t handle);
extern int32_t updateProxyTunnelPeers(int32_t handle, struct go_string config);
extern void turnProxyTunnelOff(int32_t handle);
extern char *getProxyConfig(int32_t handle);

// Copy standard UTF-8 bytes from Kotlin. Modified UTF-8 (jstring) would alter
// supplementary characters in profile IDs and regular expressions.
static int copy_geo_bytes(JNIEnv *env, jbyteArray array, struct go_string *out)
{
    jsize n;
    char *data;
    *out = (struct go_string){.str = NULL, .n = 0};
    if (array == NULL) {
        return 1;
    }
    n = (*env)->GetArrayLength(env, array);
    if (n == 0) {
        return 1;
    }
    if (n > 256 * 1024) {
        return 0;
    }
    data = malloc((size_t)n);
    if (data == NULL) {
        return 0;
    }
    (*env)->GetByteArrayRegion(env, array, 0, n, (jbyte *)data);
    if ((*env)->ExceptionCheck(env)) {
        free(data);
        return 0;
    }
    *out = (struct go_string){.str = data, .n = n};
    return 1;
}

#ifdef __ANDROID__
extern char *inspectGeoDAT(struct go_string request);

JNIEXPORT jbyteArray JNICALL
Java_com_wgtunnel_backend_GeoDatNative_requestNative(JNIEnv *env, jobject self,
                                                    jbyteArray request)
{
    struct go_string input;
    (void)self;
    if (!copy_geo_bytes(env, request, &input)) {
        return NULL;
    }
    char *result = inspectGeoDAT(input);
    free((void *)input.str);
    if (result == NULL) {
        return NULL;
    }
    jsize size = (jsize)strlen(result);
    jbyteArray response = (*env)->NewByteArray(env, size);
    if (response != NULL) {
        (*env)->SetByteArrayRegion(env, response, 0, size, (const jbyte *)result);
    }
    free(result);
    return response;
}
#endif

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_ProxyBackend_startProxy(
        JNIEnv *env, jclass c,
        jint handle, jstring ifName, jstring config, jstring uapiPath,
        jint bypass, jstring dnsConfigJson, jstring outerConfig, jstring rules, jstring password,
        jbyteArray geoConfig)
{
    const char *if_p = NULL, *cfg_p = NULL, *uapi_p = NULL, *dns_p = NULL, *outer_p = NULL;
    const char *rules_p = NULL, *password_p = NULL;
    struct go_string if_g, cfg_g, uapi_g, dns_g, outer_g, rules_g, password_g;
    struct go_string geo_g;
    int32_t ret = -1;
    (void)c;

    if (!copy_geo_bytes(env, geoConfig, &geo_g)) {
        return -1;
    }

    if_g = jstring_to_go(env, ifName, &if_p);
    cfg_g = jstring_to_go(env, config, &cfg_p);
    uapi_g = jstring_to_go(env, uapiPath, &uapi_p);
    dns_g = jstring_to_go(env, dnsConfigJson, &dns_p);
    outer_g = jstring_to_go(env, outerConfig, &outer_p);

    rules_g = jstring_to_go(env, rules, &rules_p);
    password_g = jstring_to_go(env, password, &password_p);

    if (!(*env)->ExceptionCheck(env)) {
        ret = startProxy((int32_t)handle, if_g, cfg_g, uapi_g, (int32_t)bypass, dns_g, outer_g,
                         rules_g, password_g, geo_g);
    }

    free((void *)geo_g.str);

    release_jstring(env, ifName, if_p);
    release_jstring(env, config, cfg_p);
    release_jstring(env, uapiPath, uapi_p);
    release_jstring(env, dnsConfigJson, dns_p);
    release_jstring(env, outerConfig, outer_p);
    release_jstring(env, rules, rules_p);
    release_jstring(env, password, password_p);
    return (jint)ret;
}

JNIEXPORT jboolean JNICALL
Java_com_wgtunnel_backend_ProxyBackend_replaceGeoRoutingProfile(
    JNIEnv *env, jclass c, jint handle, jbyteArray profile)
{
    (void)c;
    struct go_string profile_g = {0};
    if (!copy_geo_bytes(env, profile, &profile_g)) {
        return JNI_FALSE;
    }
    int32_t result = replaceGeoRoutingProfile((int32_t)handle, profile_g);
    free((void *)profile_g.str);
    return result ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_ProxyBackend_prepareGeoRouting(
    JNIEnv *env, jclass c, jint handle, jbyteArray environment, jstring password)
{
    (void)c;
    struct go_string env_g = {0};
    if (!copy_geo_bytes(env, environment, &env_g)) {
        return -1;
    }
    const char *password_p = NULL;
    struct go_string password_g = jstring_to_go(env, password, &password_p);
    jint result = -1;
    if (!(*env)->ExceptionCheck(env)) {
        result = prepareGeoRouting((int32_t)handle, env_g, password_g);
    }
    release_jstring(env, password, password_p);
    free((void *)env_g.str);
    return result;
}

JNIEXPORT jboolean JNICALL
Java_com_wgtunnel_backend_ProxyBackend_activateGeoRouting(JNIEnv *env, jclass c, jint handle)
{
    (void)env;
    (void)c;
    return activateGeoRouting((int32_t)handle) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_wgtunnel_backend_ProxyBackend_suspendGeoRouting(JNIEnv *env, jclass c, jint handle)
{
    (void)env;
    (void)c;
    suspendGeoRouting((int32_t)handle);
}

JNIEXPORT jstring JNICALL
Java_com_wgtunnel_backend_ProxyBackend_geoFakeIPStats(JNIEnv *env, jclass c, jint handle)
{
    (void)c;
    char *stats = geoFakeIPStats((int32_t)handle);
    if (stats == NULL) {
        return NULL;
    }
    jstring result = (*env)->NewStringUTF(env, stats);
    free(stats);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_ProxyBackend_updateProxyTunnelPeers(
        JNIEnv *env, jclass c, jint handle, jstring settings)
{
    const char *s = NULL;
    struct go_string sg;
    int32_t ret;
    (void)c;

    sg = jstring_to_go(env, settings, &s);
    ret = updateProxyTunnelPeers((int32_t)handle, sg);
    release_jstring(env, settings, s);
    return (jint)ret;
}

JNIEXPORT void JNICALL
Java_com_wgtunnel_backend_ProxyBackend_turnProxyTunnelOff(
        JNIEnv *env, jclass c, jint handle)
{
    (void)env;
    (void)c;
    turnProxyTunnelOff((int32_t)handle);
}

JNIEXPORT jstring JNICALL
Java_com_wgtunnel_backend_ProxyBackend_getProxyConfig(
        JNIEnv *env, jclass c, jint handle)
{
    char *cfg;
    jstring ret;
    (void)c;

    cfg = getProxyConfig((int32_t)handle);
    if (cfg == NULL) {
        return NULL;
    }
    ret = (*env)->NewStringUTF(env, cfg);
    free(cfg);
    return ret;
}
