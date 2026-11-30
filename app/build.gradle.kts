import java.util.Properties
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import java.security.SecureRandom

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.parcelize")
}

// Never commit the developer key. APK encryption is obfuscation, not a secret boundary.
val secrets = Properties().apply {
    val source = rootProject.file("secrets.properties")
    if (source.exists()) source.reader(Charsets.UTF_8).use { load(it) }
}
val yandexKey = providers.environmentVariable("YANDEX_API_KEY").orNull
    ?: secrets.getProperty("YANDEX_API_KEY", "")
val wrappingKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
val keyCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
    init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrappingKey, "AES"))
}
val encodedKey = Base64.getEncoder().encodeToString(keyCipher.doFinal(yandexKey.trim().toByteArray(Charsets.UTF_8)))
val encodedIv = Base64.getEncoder().encodeToString(keyCipher.iv)
val encodedWrappingKey = Base64.getEncoder().encodeToString(wrappingKey)

android {
    namespace = "ru.diploma.qrshield"
    compileSdk = 34

    defaultConfig {
        applicationId = "ru.diploma.qrshield"
        minSdk = 26
        targetSdk = 34
        versionCode = 3
        versionName = "1.2"
        manifestPlaceholders["appLabel"] = "QRista"
        buildConfigField("String", "YANDEX_KEY_CIPHER", "\"$encodedKey\"")
        buildConfigField("String", "YANDEX_KEY_IV", "\"$encodedIv\"")
        buildConfigField("String", "YANDEX_KEY_WRAPPING", "\"$encodedWrappingKey\"")
        vectorDrawables { useSupportLibrary = true }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        create("demo") {
            initWith(getByName("release"))
            applicationIdSuffix = ".preview"
            manifestPlaceholders["appLabel"] = "QRista"
            isDebuggable = false
            signingConfig = signingConfigs.getByName("debug")
            matchingFallbacks += listOf("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
}

dependencies {
    implementation("com.google.code.gson:gson:2.10.1")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.activity:activity-ktx:1.9.1")
    implementation("androidx.fragment:fragment-ktx:1.8.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
