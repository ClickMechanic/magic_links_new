class DigestMagicLinksMagicTokens < ActiveRecord::Migration[5.2]
  class MagicTokenRow < ActiveRecord::Base
    self.table_name = 'magic_links_magic_tokens'
  end

  def up
    MagicTokenRow.reset_column_information
    MagicTokenRow.find_each do |row|
      row.update_columns(token: MagicLinks::MagicToken.digest(row.token))
    end
  end

  def down
    raise ActiveRecord::IrreversibleMigration, 'Magic token digests cannot be turned back into tokens'
  end
end
