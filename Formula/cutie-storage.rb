class CutieStorage < Formula
  desc "Self-hosted S3 object store with a local file console"
  homepage "https://github.com/wonjangcloud9/cutie-storage"
  url "https://github.com/wonjangcloud9/cutie-storage.git",
      revision: "008b0a85cc55a143750c1e27d246b21efe6196db"
  version "0.1.0-preview.008b0a8"
  license "Apache-2.0"

  depends_on "rust" => :build
  depends_on "python@3.15"

  def install
    system "cargo", "build", "--locked", "--release"
    libexec.install "target/release/cutie-storage", "cutie"
    (libexec/"tools").install "tools/migrate_s3.py"
    bin.install_symlink libexec/"cutie-storage", libexec/"cutie"
    doc.install "CLI.md", "THIRD_PARTY.txt"
  end

  test do
    system bin/"cutie", "doctor", "--help"
    policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",'
    policy += '"Action":"s3:DeleteObject","Resource":"arn:aws:s3:::demo/*"}]}'
    (testpath/"policy.json").write policy
    system "/bin/sh", "-c", "#{bin}/cutie-storage --check-bucket-policy demo < policy.json"
  end
end
