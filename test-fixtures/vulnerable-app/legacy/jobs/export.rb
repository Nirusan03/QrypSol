# frozen_string_literal: true

# INTENTIONALLY VULNERABLE. Test data for QrypSol.
require 'digest'
require 'net/http'
require 'openssl'

module Export
  HELP = 'Digest::MD5 in a string is not a finding.'

  def self.partner_key
    OpenSSL::PKey::RSA.new(2048)
  end

  def self.backup_key
    OpenSSL::PKey::EC.generate('prime256v1')
  end

  def self.file_name(data)
    "export-#{Digest::MD5.hexdigest(data)}.csv"
  end

  def self.checksum(data)
    Digest::SHA1.hexdigest(data)
  end

  def self.signature(key, data)
    OpenSSL::HMAC.hexdigest('SHA256', key, data)
  end

  def self.encrypt(data, key)
    cipher = OpenSSL::Cipher.new('des-ede3-cbc')
    cipher.encrypt
    cipher.key = key
    cipher.update(data) + cipher.final
  end

  def self.upload(host, data)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.ssl_version = :TLSv1_2
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http.post('/exports', data)
  end
end
