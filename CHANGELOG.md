# Changelog

## [0.2.1](https://github.com/nomios-opensource/pytest-netconf/compare/v0.2.0...v0.2.1) (2026-12-14)


### Bug Fixes

* update dependencies ([b6cf9e2](https://github.com/nomios-opensource/pytest-netconf/commit/b6cf9e22cd4d7089d448dd35106294f51a05e7c7))

## [0.2.0](https://github.com/nomios-opensource/pytest-netconf/compare/v0.1.1...v0.2.0) (2025-11-03)


### Features

* add call tracking ([21f20aa](https://github.com/nomios-opensource/pytest-netconf/commit/21f20aa2fc95b3694c9dd5cd0ca31893e66a73b9))


### Bug Fixes

* hanging when attempting to start already running server ([38f45b5](https://github.com/nomios-opensource/pytest-netconf/commit/38f45b59f0201135f3b1ee92e22a94b9254d4dd2))
* server not shutting down socket cleanly ([20122c9](https://github.com/nomios-opensource/pytest-netconf/commit/20122c966e857edc80b39c2d101dc7e468cb6daa))
* update dependencies and netconf clients ([430fcba](https://github.com/nomios-opensource/pytest-netconf/commit/430fcba5a2701b6289db838897bc517302a0253c))

## [0.1.1](https://github.com/nomios-opensource/pytest-netconf/compare/v0.1.0...v0.1.1) (2025-01-06)


### Bug Fixes

* server restart hanging ([#5](https://github.com/nomios-opensource/pytest-netconf/issues/5)) ([397858a](https://github.com/nomios-opensource/pytest-netconf/commit/397858a9f7c0fb3632a4ba256f3b7fa47727c417))
* update dependencies ([140d31f](https://github.com/nomios-opensource/pytest-netconf/commit/140d31fc536bbba2a1db8ca10ea6379356fa3f3e))
* update dependencies ([03857e0](https://github.com/nomios-opensource/pytest-netconf/commit/03857e0542e329464698fdf6c8caa88175f2f48e))


### Documentation

* add installation instructions ([12ae0c9](https://github.com/nomios-opensource/pytest-netconf/commit/12ae0c92ed8fd56af8d6802754fb1efa51b6f9be))
* update codecov badge ([addbcfd](https://github.com/nomios-opensource/pytest-netconf/commit/addbcfdbb7489af033d822896c14fa27fc89d5c7))

## 0.1.0 (2024-08-08)


### Features

* add NETCONF SSH server ([7c4594c](https://github.com/nomios-opensource/pytest-netconf/commit/7c4594c124c91aa0560ea4d7d6e1add492dc6202))
* add SSH password authentication ([9f01ce0](https://github.com/nomios-opensource/pytest-netconf/commit/9f01ce0b3a8366e8d7bbeafb0143b0187f9445ff))
* add SSH public key authentication ([1fe8cc3](https://github.com/nomios-opensource/pytest-netconf/commit/1fe8cc3c8c1f2518da0611aa37ef43760a190b6c))
* add support for NETCONF base version 1.0 and 1.1 ([322e68a](https://github.com/nomios-opensource/pytest-netconf/commit/322e68a1cb31648065de713230c657c38630bc3a))
* add support for regex request matching ([bc29e4d](https://github.com/nomios-opensource/pytest-netconf/commit/bc29e4d090305c8d38f561401a499e64bc213411))
* add tests for popular NETCONF clients ([c4c963a](https://github.com/nomios-opensource/pytest-netconf/commit/c4c963a3ce8472d53e90acf25511fbd03ce93439))


### Bug Fixes

* add test for publickey auth using wrong key ([1bb8067](https://github.com/nomios-opensource/pytest-netconf/commit/1bb8067a6b242d1172a2f557eb1f727a665064a1))
* channel close error ([06264c4](https://github.com/nomios-opensource/pytest-netconf/commit/06264c4b4d3badd5de187f581a6bed6e11d0e3eb))
* coverage bug when testing pytest plugins ([ac27e25](https://github.com/nomios-opensource/pytest-netconf/commit/ac27e2542630fc81b8978400506604eddce29c49))
* ncclient disconnect test ([2124520](https://github.com/nomios-opensource/pytest-netconf/commit/21245206419d2806007e474437385d45ae0067ca))
* pytest-cov threading bug ([6de51c5](https://github.com/nomios-opensource/pytest-netconf/commit/6de51c55e1839adaadc433172e6e0d4e4ae7a926))
